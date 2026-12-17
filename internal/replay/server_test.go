package replay

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nosleepman1/refract/internal/chaos"
	"github.com/nosleepman1/refract/internal/tape"
)

func TestReplayServerOfflineAndMismatchDiagnostics(t *testing.T) {
	srv, err := NewServer(ServerConfig{
		Tape:      buildTestTape(),
		MatchOpts: MatchOptions{Mode: ModeSequential, IgnorePaths: []string{"$.ts"}, IgnoreQuery: []string{"nonce"}},
		SkipSleep: true,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// Hit 1 -> 201 Created (seq 1).
	r1, err := http.Post(ts.URL+"/v1/checkout?dry=false", "application/json", strings.NewReader(`{"amount":100,"ts":"x"}`))
	if err != nil {
		t.Fatalf("POST 1: %v", err)
	}
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusCreated || r1.Header.Get("X-Refract-Seq") != "1" {
		t.Fatalf("unexpected hit 1: status=%d seq=%q", r1.StatusCode, r1.Header.Get("X-Refract-Seq"))
	}

	// Hit 2 -> 409 Conflict (seq 2).
	r2, err := http.Post(ts.URL+"/v1/checkout?dry=false", "application/json", strings.NewReader(`{"amount":100,"ts":"y"}`))
	if err != nil {
		t.Fatalf("POST 2: %v", err)
	}
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusConflict || r2.Header.Get("X-Refract-Seq") != "2" {
		t.Fatalf("unexpected hit 2: status=%d seq=%q", r2.StatusCode, r2.Header.Get("X-Refract-Seq"))
	}

	// Miss -> 501 Not Implemented with diagnostics.
	missResp, err := http.Get(ts.URL + "/v1/nope")
	if err != nil {
		t.Fatalf("GET miss: %v", err)
	}
	missBody, _ := io.ReadAll(missResp.Body)
	_ = missResp.Body.Close()
	if missResp.StatusCode != http.StatusNotImplemented || missResp.Header.Get("X-Refract-Match") != "miss" {
		t.Fatalf("unexpected miss response: status=%d body=%s", missResp.StatusCode, missBody)
	}

	mResp, _ := http.Get(ts.URL + "/_refract/metrics")
	var metrics ServerMetrics
	_ = json.NewDecoder(mResp.Body).Decode(&metrics)
	_ = mResp.Body.Close()
	if metrics.Hits != 2 || metrics.Misses != 1 {
		t.Fatalf("unexpected metrics: %+v", metrics)
	}
}

func TestReplayServerDeterministicSeededChaos(t *testing.T) {
	policy, err := chaos.ProfileByName("chaos-monkey", 1337)
	if err != nil {
		t.Fatalf("ProfileByName: %v", err)
	}

	runSeq := func() []int {
		srv, err := NewServer(ServerConfig{
			Tape:        buildTestTape(),
			MatchOpts:   MatchOptions{Mode: ModeStateless},
			ChaosPolicy: policy,
			SkipSleep:   true,
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		ts := httptest.NewServer(srv)
		defer ts.Close()

		statuses := make([]int, 0, 20)
		for i := 0; i < 20; i++ {
			resp, err := http.Get(ts.URL + "/v1/users/42")
			if err != nil {
				t.Fatalf("GET %d: %v", i, err)
			}
			_ = resp.Body.Close()
			statuses = append(statuses, resp.StatusCode)
		}
		return statuses
	}

	s1 := runSeq()
	s2 := runSeq()
	for i := range s1 {
		if s1[i] != s2[i] {
			t.Fatalf("chaos replay diverged at step %d: %v vs %v", i, s1, s2)
		}
	}
}

func TestReplayServerSSEChunkStreamingAndMidStreamChaos(t *testing.T) {
	sseTape := &tape.Tape{
		Header: tape.Header{Version: tape.FormatVersion},
		Exchanges: []tape.Exchange{
			{
				Seq: 1,
				Request: tape.RequestRecord{
					Method: http.MethodPost,
					Path:   "/v1/chat/completions",
				},
				Response: tape.ResponseRecord{
					Status:  http.StatusOK,
					Headers: map[string][]string{"Content-Type": {"text/event-stream"}},
					StreamChunks: []tape.StreamChunk{
						{DeltaMs: 1, Data: `{"delta":"Hello"}`},
						{DeltaMs: 1, Data: `{"delta":" world"}`},
						{DeltaMs: 1, Data: `[DONE]`},
					},
				},
			},
		},
	}

	srv, err := NewServer(ServerConfig{
		Tape:      sseTape,
		MatchOpts: MatchOptions{Mode: ModeStateless},
		ChaosPolicy: chaos.Policy{
			Enabled:       true,
			Seed:          9,
			TruncateRate:  1.0,
			TruncateRatio: 0.67,
		},
		SkipSleep: true,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST sse: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.Header.Get("X-Refract-Stream") != "sse" {
		t.Fatalf("expected X-Refract-Stream=sse, got %q", resp.Header.Get("X-Refract-Stream"))
	}
	if !strings.Contains(string(body), "Hello") || !strings.Contains(string(body), "world") || strings.Contains(string(body), "[DONE]") {
		t.Fatalf("expected 2 of 3 SSE chunks due to mid-stream truncation chaos, got:\n%s", body)
	}
}
