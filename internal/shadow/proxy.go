// Package shadow implements a non-blocking dark-launch shadow mirroring proxy
// that serves primary traffic synchronously while asynchronously replaying
// requests to a candidate upstream and computing live semantic diffs.
package shadow

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nosleepman1/refract/internal/diff"
	"github.com/nosleepman1/refract/internal/tape"
)

const (
	defaultWorkers          = 8
	defaultQueueSize        = 256
	defaultCandidateTimeout = 5 * time.Second
	defaultMaxBodyBytes     = 4 * 1024 * 1024
	maxRecentDivergences    = 100
)

// Config configures the dark-launch shadow mirroring proxy.
type Config struct {
	Primary          *url.URL
	Candidate        *url.URL
	Workers          int
	QueueSize        int
	CandidateTimeout time.Duration
	DiffOpts         diff.Options
	MaxBodyBytes     int64
	OnDivergence     func(DivergenceEvent)
}

// DivergenceEvent captures one live mismatch observed between primary and candidate.
type DivergenceEvent struct {
	Timestamp       time.Time      `json:"timestamp"`
	Method          string         `json:"method"`
	Path            string         `json:"path"`
	PrimaryStatus   int            `json:"primary_status"`
	CandidateStatus int            `json:"candidate_status"`
	PrimaryMs       float64        `json:"primary_ms"`
	CandidateMs     float64        `json:"candidate_ms"`
	Findings        []diff.Finding `json:"findings,omitempty"`
	Error           string         `json:"error,omitempty"`
}

// Metrics summarizes live shadowing counts.
type Metrics struct {
	Total           int64 `json:"total"`
	Mirrored        int64 `json:"mirrored"`
	Dropped         int64 `json:"dropped"`
	Matched         int64 `json:"matched"`
	Breaking        int64 `json:"breaking"`
	Warnings        int64 `json:"warnings"`
	CandidateErrors int64 `json:"candidate_errors"`
}

type mirrorJob struct {
	method  string
	path    string
	query   string
	headers http.Header
	body    []byte
	primary tape.Exchange
}

// Proxy mirrors primary HTTP traffic asynchronously to a candidate server.
type Proxy struct {
	cfg           Config
	primaryProxy  *httputil.ReverseProxy
	client        *http.Client
	jobs          chan mirrorJob
	wg            sync.WaitGroup
	closeOnce     sync.Once
	closed        atomic.Bool
	divMu         sync.Mutex
	divergences   []DivergenceEvent
	total         atomic.Int64
	mirrored      atomic.Int64
	dropped       atomic.Int64
	matched       atomic.Int64
	breaking      atomic.Int64
	warnings      atomic.Int64
	candidateErrs atomic.Int64
}

// NewProxy initializes a non-blocking shadow Proxy and starts its worker pool.
func NewProxy(cfg Config) (*Proxy, error) {
	if cfg.Primary == nil || cfg.Candidate == nil {
		return nil, fmt.Errorf("shadow proxy: primary and candidate URLs are required")
	}
	if cfg.Workers <= 0 {
		cfg.Workers = defaultWorkers
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = defaultQueueSize
	}
	if cfg.CandidateTimeout <= 0 {
		cfg.CandidateTimeout = defaultCandidateTimeout
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = defaultMaxBodyBytes
	}

	p := &Proxy{
		cfg:    cfg,
		client: &http.Client{Timeout: cfg.CandidateTimeout},
		jobs:   make(chan mirrorJob, cfg.QueueSize),
	}

	rp := httputil.NewSingleHostReverseProxy(cfg.Primary)
	origDirector := rp.Director
	rp.Director = func(req *http.Request) {
		origDirector(req)
		req.Host = cfg.Primary.Host
	}
	rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		http.Error(w, fmt.Sprintf("refract primary upstream error: %v", err), http.StatusBadGateway)
	}
	p.primaryProxy = rp

	for i := 0; i < cfg.Workers; i++ {
		p.wg.Add(1)
		go p.worker()
	}
	return p, nil
}

// ServeHTTP handles metrics/divergence introspection routes and proxies all other
// traffic synchronously to Primary while mirroring non-blocking to Candidate.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/_refract/metrics":
		writeJSONResponse(w, http.StatusOK, p.Metrics())
		return
	case "/_refract/divergences":
		writeJSONResponse(w, http.StatusOK, p.Divergences())
		return
	}

	p.total.Add(1)
	start := time.Now()

	reqBody, _ := readLimited(r.Body, p.cfg.MaxBodyBytes)
	if r.Body != nil {
		_ = r.Body.Close()
	}
	r.Body = io.NopCloser(bytes.NewReader(reqBody))
	clonedHeaders := r.Header.Clone()

	capW := &shadowCaptureWriter{
		header: make(http.Header),
		status: http.StatusOK,
		maxCap: p.cfg.MaxBodyBytes,
	}
	p.primaryProxy.ServeHTTP(capW, r)
	primaryMs := float64(time.Since(start).Microseconds()) / 1000.0

	respBytes := capW.buf.Bytes()
	copyHeaders(w.Header(), capW.header)
	w.WriteHeader(capW.status)
	_, _ = w.Write(respBytes)

	if p.closed.Load() {
		return
	}

	pBody, pEnc, pSum := tape.EncodeBody(respBytes)
	primaryEx := tape.Exchange{
		DurationMs: primaryMs,
		Request: tape.RequestRecord{
			Method: r.Method,
			Path:   r.URL.Path,
		},
		Response: tape.ResponseRecord{
			Status:       capW.status,
			Headers:      tape.CloneHeaders(capW.header),
			Body:         pBody,
			BodyEncoding: pEnc,
			BodySHA256:   pSum,
		},
	}

	job := mirrorJob{
		method:  r.Method,
		path:    r.URL.Path,
		query:   r.URL.RawQuery,
		headers: clonedHeaders,
		body:    reqBody,
		primary: primaryEx,
	}
	select {
	case p.jobs <- job:
	default:
		p.dropped.Add(1)
	}
}

func (p *Proxy) worker() {
	defer p.wg.Done()
	for job := range p.jobs {
		p.processJob(job)
	}
}

func (p *Proxy) processJob(job mirrorJob) {
	p.mirrored.Add(1)
	targetURL := *p.cfg.Candidate
	targetURL.Path = singleJoiningSlash(p.cfg.Candidate.Path, job.path)
	targetURL.RawQuery = job.query

	ctx, cancel := context.WithTimeout(context.Background(), p.cfg.CandidateTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, job.method, targetURL.String(), bytes.NewReader(job.body))
	if err != nil {
		p.recordCandidateError(job, 0, err)
		return
	}
	for k, vals := range job.headers {
		if strings.EqualFold(k, "Host") {
			continue
		}
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}

	start := time.Now()
	resp, err := p.client.Do(req)
	candMs := float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil {
		p.recordCandidateError(job, candMs, err)
		return
	}
	candBody, _ := readLimited(resp.Body, p.cfg.MaxBodyBytes)
	_ = resp.Body.Close()

	cBodyStr, cEnc, cSum := tape.EncodeBody(candBody)
	candEx := tape.Exchange{
		DurationMs: candMs,
		Request:    job.primary.Request,
		Response: tape.ResponseRecord{
			Status:       resp.StatusCode,
			Headers:      tape.CloneHeaders(resp.Header),
			Body:         cBodyStr,
			BodyEncoding: cEnc,
			BodySHA256:   cSum,
		},
	}

	endpoint := strings.ToUpper(job.method) + " " + job.path
	findings := diff.CompareExchanges(endpoint, job.primary, candEx, p.cfg.DiffOpts)
	if len(findings) == 0 {
		p.matched.Add(1)
		return
	}

	hasBreak := false
	hasWarn := false
	for _, f := range findings {
		switch f.Severity {
		case diff.SeverityBreaking:
			hasBreak = true
		case diff.SeverityWarning:
			hasWarn = true
		}
	}
	if hasBreak {
		p.breaking.Add(1)
	}
	if hasWarn {
		p.warnings.Add(1)
	}

	ev := DivergenceEvent{
		Timestamp:       time.Now().UTC(),
		Method:          job.method,
		Path:            job.path,
		PrimaryStatus:   job.primary.Response.Status,
		CandidateStatus: resp.StatusCode,
		PrimaryMs:       job.primary.DurationMs,
		CandidateMs:     candMs,
		Findings:        findings,
	}
	p.appendDivergence(ev)
}

func (p *Proxy) recordCandidateError(job mirrorJob, candMs float64, err error) {
	p.candidateErrs.Add(1)
	p.breaking.Add(1)
	ev := DivergenceEvent{
		Timestamp:     time.Now().UTC(),
		Method:        job.method,
		Path:          job.path,
		PrimaryStatus: job.primary.Response.Status,
		PrimaryMs:     job.primary.DurationMs,
		CandidateMs:   candMs,
		Error:         err.Error(),
		Findings: []diff.Finding{{
			Severity: diff.SeverityBreaking,
			Kind:     diff.KindStatusRegression,
			Endpoint: strings.ToUpper(job.method) + " " + job.path,
			Message:  fmt.Sprintf("candidate mirror request failed: %v", err),
		}},
	}
	p.appendDivergence(ev)
}

func (p *Proxy) appendDivergence(ev DivergenceEvent) {
	p.divMu.Lock()
	if len(p.divergences) >= maxRecentDivergences {
		p.divergences = append(p.divergences[1:], ev)
	} else {
		p.divergences = append(p.divergences, ev)
	}
	p.divMu.Unlock()

	if p.cfg.OnDivergence != nil {
		p.cfg.OnDivergence(ev)
	}
}

// Metrics returns a point-in-time snapshot of shadow proxy counters.
func (p *Proxy) Metrics() Metrics {
	return Metrics{
		Total:           p.total.Load(),
		Mirrored:        p.mirrored.Load(),
		Dropped:         p.dropped.Load(),
		Matched:         p.matched.Load(),
		Breaking:        p.breaking.Load(),
		Warnings:        p.warnings.Load(),
		CandidateErrors: p.candidateErrs.Load(),
	}
}

// Divergences returns a copy of recent divergence events.
func (p *Proxy) Divergences() []DivergenceEvent {
	p.divMu.Lock()
	defer p.divMu.Unlock()
	out := make([]DivergenceEvent, len(p.divergences))
	copy(out, p.divergences)
	return out
}

// Close stops accepting new shadow jobs and waits for in-flight workers to drain.
func (p *Proxy) Close() error {
	p.closeOnce.Do(func() {
		p.closed.Store(true)
		close(p.jobs)
		p.wg.Wait()
	})
	return nil
}

func readLimited(body io.ReadCloser, limit int64) ([]byte, error) {
	if body == nil {
		return nil, nil
	}
	return io.ReadAll(io.LimitReader(body, limit))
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

func writeJSONResponse(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

type shadowCaptureWriter struct {
	header      http.Header
	status      int
	wroteHeader bool
	buf         bytes.Buffer
	maxCap      int64
}

func (w *shadowCaptureWriter) Header() http.Header { return w.header }

func (w *shadowCaptureWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.status = code
	w.wroteHeader = true
}

func (w *shadowCaptureWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	rem := w.maxCap - int64(w.buf.Len())
	if rem > 0 {
		if int64(len(p)) <= rem {
			w.buf.Write(p)
		} else {
			w.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}
