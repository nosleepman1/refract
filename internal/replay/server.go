package replay

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nosleepman1/refract/internal/chaos"
	"github.com/nosleepman1/refract/internal/sse"
	"github.com/nosleepman1/refract/internal/tape"
)

// ServerConfig configures an offline replay server.
type ServerConfig struct {
	Tape                   *tape.Tape
	MatchOpts              MatchOptions
	ChaosPolicy            chaos.Policy
	RespectRecordedLatency bool
	SkipSleep              bool
	MaxBodyBytes           int64
}

// ServerMetrics exposes atomic counters for a replay server.
type ServerMetrics struct {
	Hits          int64 `json:"hits"`
	Misses        int64 `json:"misses"`
	ChaosInjected int64 `json:"chaos_injected"`
}

// Server serves recorded responses offline and injects deterministic chaos.
type Server struct {
	cfg           ServerConfig
	matcher       *Matcher
	chaos         *chaos.Engine
	hits          atomic.Int64
	misses        atomic.Int64
	chaosInjected atomic.Int64
}

// NewServer creates an offline replay Server from cfg.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Tape == nil {
		return nil, fmt.Errorf("replay server: nil tape")
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 4 * 1024 * 1024
	}
	return &Server{
		cfg:     cfg,
		matcher: NewMatcher(cfg.Tape, cfg.MatchOpts),
		chaos:   chaos.NewEngine(cfg.ChaosPolicy),
	}, nil
}

// ServeHTTP handles /_refract/metrics and replays matched tape exchanges.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/_refract/metrics" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.Metrics())
		return
	}

	var reqBody []byte
	if r.Body != nil {
		reqBody, _ = io.ReadAll(io.LimitReader(r.Body, s.cfg.MaxBodyBytes))
		_ = r.Body.Close()
	}

	res := MatchHTTPRequest(s.matcher, r, reqBody)
	if !res.Matched || res.Exchange == nil {
		s.misses.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Refract-Match", "miss")
		w.WriteHeader(http.StatusNotImplemented)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":       "refract_replay_miss",
			"method":      r.Method,
			"path":        r.URL.Path,
			"diagnostics": res.Diagnostics,
		})
		return
	}

	s.hits.Add(1)
	ex := res.Exchange

	if s.cfg.RespectRecordedLatency && ex.DurationMs > 0 && !s.cfg.SkipSleep {
		sleepContext(r, time.Duration(ex.DurationMs*float64(time.Millisecond)))
	}

	decision := s.chaos.Evaluate(r.Method, r.URL.Path)
	if decision.Applied {
		s.chaosInjected.Add(1)
		if decision.Delay > 0 && !s.cfg.SkipSleep {
			sleepContext(r, decision.Delay)
		}
		if decision.Reason != "" {
			w.Header().Set("X-Refract-Chaos", decision.Reason)
		}
		w.Header().Set("X-Refract-Chaos-Seed", fmt.Sprintf("%d", decision.Seed))
		w.Header().Set("X-Refract-Chaos-Step", fmt.Sprintf("%d", decision.Step))
	}

	w.Header().Set("X-Refract-Match", res.Tier)
	w.Header().Set("X-Refract-Seq", fmt.Sprintf("%d", ex.Seq))

	if decision.InjectStatus > 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(decision.InjectStatus)
		_, _ = w.Write(decision.InjectBody)
		return
	}

	for k, vals := range ex.Response.Headers {
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Transfer-Encoding") {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}

	body, err := tape.DecodeBody(ex.Response.Body, ex.Response.BodyEncoding)
	if err != nil {
		http.Error(w, fmt.Sprintf("decode recorded response: %v", err), http.StatusInternalServerError)
		return
	}
	status := ex.Response.Status
	if status == 0 {
		status = http.StatusOK
	}

	chunks := ex.Response.StreamChunks
	if len(chunks) == 0 && sse.IsEventStream(tape.FirstHeader(ex.Response.Headers, "Content-Type")) && len(body) > 0 {
		chunks = sse.Parse(body)
	}
	if len(chunks) > 0 {
		w.Header().Set("X-Refract-Stream", "sse")
		maxChunks := 0
		if decision.TruncateRatio > 0 {
			maxChunks = max(1, int(float64(len(chunks))*decision.TruncateRatio))
		}
		w.WriteHeader(status)
		_, _ = sse.ReplayStream(r.Context(), w, chunks, sse.ReplayOptions{
			RespectTiming: s.cfg.RespectRecordedLatency && !s.cfg.SkipSleep,
			MaxChunks:     maxChunks,
		})
		return
	}

	if decision.TruncateRatio > 0 {
		body = chaos.ApplyTruncation(body, decision.TruncateRatio)
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// Metrics returns a snapshot of replay server hit/miss/chaos counts.
func (s *Server) Metrics() ServerMetrics {
	return ServerMetrics{
		Hits:          s.hits.Load(),
		Misses:        s.misses.Load(),
		ChaosInjected: s.chaosInjected.Load(),
	}
}

func sleepContext(r *http.Request, d time.Duration) {
	if d <= 0 {
		return
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-r.Context().Done():
	}
}
