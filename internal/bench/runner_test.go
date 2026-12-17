package bench

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nosleepman1/refract/internal/tape"
)

func TestBenchRunnerRequestsDurationAndSVG(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n%5 == 0 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	tp := &tape.Tape{
		Header: tape.Header{Version: tape.FormatVersion},
		Exchanges: []tape.Exchange{
			{Seq: 1, Request: tape.RequestRecord{Method: http.MethodGet, Path: "/v1/orders/42"}},
			{Seq: 2, Request: tape.RequestRecord{Method: http.MethodGet, Path: "/v1/health"}},
		},
	}

	runner, err := NewRunner(Options{
		Target:        u,
		VUs:           3,
		TotalRequests: 25,
		ExtraHeaders:  map[string]string{"X-Load": "1"},
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	res, err := runner.Run(context.Background(), tp)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.TotalRequests != 25 || res.Succeeded != 20 || res.Failed != 5 {
		t.Fatalf("unexpected counts: %+v", res)
	}
	if res.P50Ms > res.P95Ms || res.P95Ms > res.P99Ms || res.P99Ms > res.P999Ms {
		t.Fatalf("percentiles not monotonic: %+v", res)
	}
	if len(res.Buckets) == 0 || len(res.Endpoints) != 2 {
		t.Fatalf("unexpected buckets/endpoints: buckets=%d endpoints=%d", len(res.Buckets), len(res.Endpoints))
	}

	term := string(RenderTerminal(res))
	if !strings.Contains(term, "[refract bench]") || !strings.Contains(term, "Per-Endpoint Percentiles:") {
		t.Errorf("unexpected terminal output:\n%s", term)
	}

	svg := string(RenderSVG(res))
	if !strings.Contains(svg, "<svg") || !strings.Contains(svg, "</svg>") || !strings.Contains(svg, "#38BDF8") {
		t.Errorf("invalid SVG chart:\n%s", svg)
	}

	// Duration + RPS-paced mode.
	paced, err := NewRunner(Options{
		Target:   u,
		VUs:      2,
		Duration: 80 * time.Millisecond,
		RPS:      100,
	})
	if err != nil {
		t.Fatalf("NewRunner paced: %v", err)
	}
	pRes, err := paced.Run(context.Background(), tp)
	if err != nil || pRes.TotalRequests == 0 {
		t.Fatalf("paced Run failed: res=%+v err=%v", pRes, err)
	}
}
