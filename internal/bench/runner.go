// Package bench implements a concurrent, deterministic HTTP load runner
// driven by recorded traffic tapes with microsecond latency histograms and SVG
// distribution charts.
package bench

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nosleepman1/refract/internal/schema"
	"github.com/nosleepman1/refract/internal/tape"
)

// Options configures a load benchmark against Target.
type Options struct {
	Target        *url.URL
	VUs           int
	TotalRequests int
	Duration      time.Duration
	RPS           float64
	Timeout       time.Duration
	ExtraHeaders  map[string]string
}

// HistBucket counts latencies falling in [LowerMs, UpperMs].
type HistBucket struct {
	LowerMs float64 `json:"lower_ms"`
	UpperMs float64 `json:"upper_ms"`
	Count   int     `json:"count"`
}

// EndpointBench summarizes load metrics for a single clustered endpoint.
type EndpointBench struct {
	Endpoint string  `json:"endpoint"`
	Count    int     `json:"count"`
	Errors   int     `json:"errors"`
	P50Ms    float64 `json:"p50_ms"`
	P95Ms    float64 `json:"p95_ms"`
	P99Ms    float64 `json:"p99_ms"`
}

// Result contains aggregated throughput, status breakdown, percentiles, and
// histogram buckets for a load test run.
type Result struct {
	Target        string          `json:"target"`
	TotalRequests int             `json:"total_requests"`
	Succeeded     int             `json:"succeeded"`
	Failed        int             `json:"failed"`
	StatusCounts  map[int]int     `json:"status_counts"`
	DurationSec   float64         `json:"duration_sec"`
	ActualRPS     float64         `json:"actual_rps"`
	MinMs         float64         `json:"min_ms"`
	MeanMs        float64         `json:"mean_ms"`
	P50Ms         float64         `json:"p50_ms"`
	P90Ms         float64         `json:"p90_ms"`
	P95Ms         float64         `json:"p95_ms"`
	P99Ms         float64         `json:"p99_ms"`
	P999Ms        float64         `json:"p999_ms"`
	MaxMs         float64         `json:"max_ms"`
	Buckets       []HistBucket    `json:"buckets,omitempty"`
	Endpoints     []EndpointBench `json:"endpoints,omitempty"`
}

// Runner executes load tests replaying tape exchanges concurrently.
type Runner struct {
	opts   Options
	client *http.Client
}

// NewRunner creates a Runner validated for opts.Target.
func NewRunner(opts Options) (*Runner, error) {
	if opts.Target == nil {
		return nil, fmt.Errorf("bench runner: nil target URL")
	}
	if opts.VUs <= 0 {
		opts.VUs = 4
	}
	if opts.TotalRequests <= 0 && opts.Duration <= 0 {
		opts.TotalRequests = 50
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	return &Runner{
		opts:   opts,
		client: &http.Client{Timeout: opts.Timeout},
	}, nil
}

type sample struct {
	endpoint string
	status   int
	ms       float64
	ok       bool
}

// Run executes the configured load test against opts.Target using exchanges from t.
func (r *Runner) Run(ctx context.Context, t *tape.Tape) (*Result, error) {
	if t == nil || len(t.Exchanges) == 0 {
		return nil, fmt.Errorf("bench run: tape must contain at least one exchange")
	}

	clusterer := schema.NewPathClusterer(3)
	for _, ex := range t.Exchanges {
		clusterer.Add(ex.Request.Path)
	}
	epNames := make([]string, len(t.Exchanges))
	for i, ex := range t.Exchanges {
		tpl, _ := clusterer.Template(ex.Request.Path)
		epNames[i] = strings.ToUpper(ex.Request.Method) + " " + tpl
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if r.opts.Duration > 0 {
		runCtx, cancel = context.WithTimeout(ctx, r.opts.Duration)
		defer cancel()
	}

	var paceCh <-chan time.Time
	if r.opts.RPS > 0 {
		interval := time.Duration(float64(time.Second) / r.opts.RPS)
		if interval < time.Microsecond {
			interval = time.Microsecond
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		paceCh = ticker.C
	}

	var seq atomic.Int64
	var mu sync.Mutex
	samples := make([]sample, 0, max(64, r.opts.TotalRequests))

	startAll := time.Now()
	var wg sync.WaitGroup
	nEx := len(t.Exchanges)

	for vu := 0; vu < r.opts.VUs; vu++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for {
				if runCtx.Err() != nil {
					return
				}
				idx := int(seq.Add(1)) - 1
				if r.opts.TotalRequests > 0 && idx >= r.opts.TotalRequests {
					return
				}
				if paceCh != nil {
					select {
					case <-paceCh:
					case <-runCtx.Done():
						return
					}
				}
				exIdx := idx % nEx
				s := r.doOne(runCtx, t.Exchanges[exIdx], epNames[exIdx])
				mu.Lock()
				samples = append(samples, s)
				mu.Unlock()
			}
		}(vu)
	}
	wg.Wait()
	elapsed := time.Since(startAll).Seconds()
	if elapsed <= 0 {
		elapsed = 0.000001
	}

	return aggregate(r.opts.Target.String(), samples, elapsed), nil
}

func (r *Runner) doOne(ctx context.Context, ex tape.Exchange, endpoint string) sample {
	u := *r.opts.Target
	u.Path = singleJoiningSlash(r.opts.Target.Path, ex.Request.Path)
	u.RawQuery = ex.Request.RawQuery

	bodyBytes, _ := tape.DecodeBody(ex.Request.Body, ex.Request.BodyEncoding)
	req, err := http.NewRequestWithContext(ctx, ex.Request.Method, u.String(), bytes.NewReader(bodyBytes))
	if err != nil {
		return sample{endpoint: endpoint, status: 0, ms: 0, ok: false}
	}
	for k, vals := range ex.Request.Headers {
		if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	for k, v := range r.opts.ExtraHeaders {
		req.Header.Set(k, v)
	}

	start := time.Now()
	resp, err := r.client.Do(req)
	ms := float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil {
		return sample{endpoint: endpoint, status: 0, ms: ms, ok: false}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4*1024*1024))
	_ = resp.Body.Close()
	ok := resp.StatusCode >= 200 && resp.StatusCode < 500
	return sample{endpoint: endpoint, status: resp.StatusCode, ms: ms, ok: ok}
}

func aggregate(target string, samples []sample, elapsedSec float64) *Result {
	res := &Result{
		Target:        target,
		TotalRequests: len(samples),
		StatusCounts:  make(map[int]int),
		DurationSec:   elapsedSec,
		ActualRPS:     float64(len(samples)) / elapsedSec,
	}
	if len(samples) == 0 {
		return res
	}

	lats := make([]float64, 0, len(samples))
	epMap := make(map[string][]sample)
	var sum float64

	for _, s := range samples {
		lats = append(lats, s.ms)
		sum += s.ms
		if s.status > 0 {
			res.StatusCounts[s.status]++
		}
		if s.ok {
			res.Succeeded++
		} else {
			res.Failed++
		}
		epMap[s.endpoint] = append(epMap[s.endpoint], s)
	}
	sort.Float64s(lats)

	res.MinMs = lats[0]
	res.MaxMs = lats[len(lats)-1]
	res.MeanMs = sum / float64(len(lats))
	res.P50Ms = pct(lats, 0.50)
	res.P90Ms = pct(lats, 0.90)
	res.P95Ms = pct(lats, 0.95)
	res.P99Ms = pct(lats, 0.99)
	res.P999Ms = pct(lats, 0.999)
	res.Buckets = buildHistogram(lats, 10)

	epKeys := make([]string, 0, len(epMap))
	for k := range epMap {
		epKeys = append(epKeys, k)
	}
	sort.Strings(epKeys)
	for _, k := range epKeys {
		list := epMap[k]
		epLats := make([]float64, len(list))
		errs := 0
		for i, s := range list {
			epLats[i] = s.ms
			if !s.ok {
				errs++
			}
		}
		sort.Float64s(epLats)
		res.Endpoints = append(res.Endpoints, EndpointBench{
			Endpoint: k,
			Count:    len(list),
			Errors:   errs,
			P50Ms:    pct(epLats, 0.50),
			P95Ms:    pct(epLats, 0.95),
			P99Ms:    pct(epLats, 0.99),
		})
	}
	return res
}

func buildHistogram(sorted []float64, numBuckets int) []HistBucket {
	if len(sorted) == 0 || numBuckets <= 0 {
		return nil
	}
	lo := sorted[0]
	hi := sorted[len(sorted)-1]
	span := hi - lo
	if span <= 0 {
		return []HistBucket{{LowerMs: lo, UpperMs: hi, Count: len(sorted)}}
	}
	step := span / float64(numBuckets)
	buckets := make([]HistBucket, numBuckets)
	for i := 0; i < numBuckets; i++ {
		buckets[i] = HistBucket{
			LowerMs: lo + float64(i)*step,
			UpperMs: lo + float64(i+1)*step,
		}
	}
	for _, v := range sorted {
		idx := int((v - lo) / step)
		if idx >= numBuckets {
			idx = numBuckets - 1
		}
		if idx < 0 {
			idx = 0
		}
		buckets[idx].Count++
	}
	return buckets
}

func pct(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 {
		return sorted[0]
	}
	idx := p * float64(len(sorted)-1)
	lo := int(math.Floor(idx))
	hi := int(math.Ceil(idx))
	if lo == hi {
		return sorted[lo]
	}
	return sorted[lo] + (idx-float64(lo))*(sorted[hi]-sorted[lo])
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	}
	return a + b
}
