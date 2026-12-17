// Package proxy implements a bounded, secret-redacting HTTP reverse proxy
// recorder that captures live traffic directly into Merkle-chained tapes.
package proxy

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/nosleepman1/refract/internal/redact"
	"github.com/nosleepman1/refract/internal/sse"
	"github.com/nosleepman1/refract/internal/tape"
)

const defaultMaxBodyBytes int64 = 4 * 1024 * 1024 // 4 MiB

// Stats exposes atomic proxy recorder counters.
type Stats struct {
	TotalRequests     int64 `json:"total_requests"`
	Errors            int64 `json:"errors"`
	BytesRecorded     int64 `json:"bytes_recorded"`
	RedactionsApplied int64 `json:"redactions_applied"`
}

// Config configures the reverse proxy recorder.
type Config struct {
	Upstream      *url.URL
	Writer        *tape.Writer
	Redactor      *redact.Redactor
	MaxBodyBytes  int64
	InjectHeaders bool
	OnExchange    func(tape.Exchange)
}

// Recorder is an http.Handler that proxies traffic to Upstream, scrubs secrets,
// and appends verified exchanges to Writer.
type Recorder struct {
	cfg           Config
	proxy         *httputil.ReverseProxy
	totalRequests atomic.Int64
	errors        atomic.Int64
	bytesRecorded atomic.Int64
	redactions    atomic.Int64
}

// NewRecorder initializes a Recorder for cfg.Upstream.
func NewRecorder(cfg Config) (*Recorder, error) {
	if cfg.Upstream == nil {
		return nil, fmt.Errorf("proxy recorder: nil upstream URL")
	}
	if cfg.Writer == nil {
		return nil, fmt.Errorf("proxy recorder: nil tape writer")
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = defaultMaxBodyBytes
	}
	if cfg.Redactor == nil {
		r, err := redact.New(redact.Config{Mode: redact.ModeTokenize})
		if err != nil {
			return nil, fmt.Errorf("proxy recorder: init default redactor: %w", err)
		}
		cfg.Redactor = r
	}

	rec := &Recorder{cfg: cfg}
	rp := httputil.NewSingleHostReverseProxy(cfg.Upstream)
	origDirector := rp.Director
	rp.Director = func(req *http.Request) {
		origDirector(req)
		req.Host = cfg.Upstream.Host
	}
	rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		rec.errors.Add(1)
		http.Error(w, fmt.Sprintf("refract upstream error: %v", err), http.StatusBadGateway)
	}
	rec.proxy = rp
	return rec, nil
}

// ServeHTTP forwards the incoming request to Upstream and records the exchange.
func (r *Recorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.totalRequests.Add(1)
	start := time.Now()

	reqBody, reqTrunc, err := readBoundedBody(req.Body, r.cfg.MaxBodyBytes)
	if req.Body != nil {
		_ = req.Body.Close()
	}
	if err != nil {
		r.errors.Add(1)
		http.Error(w, fmt.Sprintf("read request body: %v", err), http.StatusBadRequest)
		return
	}
	// Restore the request body for the upstream proxy.
	req.Body = io.NopCloser(bytes.NewReader(reqBody))

	reqHeaders := tape.CloneHeaders(req.Header)
	capWriter := &captureResponseWriter{
		header:    make(http.Header),
		status:    http.StatusOK,
		maxCap:    r.cfg.MaxBodyBytes,
		lastWrite: start,
	}

	r.proxy.ServeHTTP(capWriter, req)
	elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0

	respHeaders := tape.CloneHeaders(capWriter.header)
	reqStr, reqEnc, reqSum := tape.EncodeBody(reqBody)
	respBytes := capWriter.buf.Bytes()

	var streamChunks []tape.StreamChunk
	var sseRedactions int
	if sse.IsEventStream(capWriter.header.Get("Content-Type")) && len(respBytes) > 0 {
		parsed := sse.Parse(respBytes)
		for i := range parsed {
			if i < len(capWriter.chunkDeltas) {
				parsed[i].DeltaMs = capWriter.chunkDeltas[i]
			}
		}
		cleanChunks, n := sse.RedactChunks(parsed, r.cfg.Redactor)
		streamChunks = cleanChunks
		sseRedactions = n
		if n > 0 {
			respBytes = sse.FormatAll(cleanChunks)
		}
	}

	respStr, respEnc, respSum := tape.EncodeBody(respBytes)

	ex := tape.Exchange{
		Timestamp:  start.UTC(),
		DurationMs: elapsedMs,
		Request: tape.RequestRecord{
			Method:       req.Method,
			Path:         req.URL.Path,
			RawQuery:     req.URL.RawQuery,
			Headers:      reqHeaders,
			Body:         reqStr,
			BodyEncoding: reqEnc,
			BodyBytes:    len(reqBody),
			BodySHA256:   reqSum,
		},
		Response: tape.ResponseRecord{
			Status:       capWriter.status,
			Headers:      respHeaders,
			Body:         respStr,
			BodyEncoding: respEnc,
			BodyBytes:    len(respBytes),
			BodySHA256:   respSum,
			StreamChunks: streamChunks,
		},
		Meta: tape.ExchangeMeta{
			RedactionsApplied: sseRedactions,
			Truncated:         reqTrunc || capWriter.truncated,
		},
	}

	cleanEx, redCount := r.cfg.Redactor.RedactExchange(ex)
	savedEx, appendErr := r.cfg.Writer.Append(cleanEx)
	if appendErr != nil {
		r.errors.Add(1)
	} else {
		r.bytesRecorded.Add(int64(len(reqBody) + len(respBytes)))
		r.redactions.Add(int64(sseRedactions + redCount))
		if r.cfg.OnExchange != nil {
			r.cfg.OnExchange(savedEx)
		}
	}

	copyHTTPHeaders(w.Header(), capWriter.header)
	if r.cfg.InjectHeaders && appendErr == nil {
		w.Header().Set("X-Refract-Seq", fmt.Sprintf("%d", savedEx.Seq))
		w.Header().Set("X-Refract-Entry-Hash", savedEx.EntryHash)
	}
	w.WriteHeader(capWriter.status)
	_, _ = w.Write(respBytes)
}

// Stats returns a snapshot of proxy recorder telemetry.
func (r *Recorder) Stats() Stats {
	return Stats{
		TotalRequests:     r.totalRequests.Load(),
		Errors:            r.errors.Load(),
		BytesRecorded:     r.bytesRecorded.Load(),
		RedactionsApplied: r.redactions.Load(),
	}
}

func readBoundedBody(body io.ReadCloser, limit int64) ([]byte, bool, error) {
	if body == nil {
		return nil, false, nil
	}
	lr := io.LimitReader(body, limit+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > limit {
		return data[:limit], true, nil
	}
	return data, false, nil
}

type captureResponseWriter struct {
	header      http.Header
	status      int
	wroteHeader bool
	buf         bytes.Buffer
	maxCap      int64
	truncated   bool
	lastWrite   time.Time
	chunkDeltas []float64
}

func (w *captureResponseWriter) Header() http.Header {
	return w.header
}

func (w *captureResponseWriter) Flush() {}

func (w *captureResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.status = code
	w.wroteHeader = true
}

func (w *captureResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if sse.IsEventStream(w.header.Get("Content-Type")) && len(p) > 0 {
		now := time.Now()
		deltaMs := float64(now.Sub(w.lastWrite).Microseconds()) / 1000.0
		w.lastWrite = now
		w.chunkDeltas = append(w.chunkDeltas, deltaMs)
	}
	remaining := w.maxCap - int64(w.buf.Len())
	if remaining > 0 {
		if int64(len(p)) <= remaining {
			w.buf.Write(p)
		} else {
			w.buf.Write(p[:remaining])
			w.truncated = true
		}
	} else if len(p) > 0 {
		w.truncated = true
	}
	return len(p), nil
}

func copyHTTPHeaders(dst, src http.Header) {
	for k, vals := range src {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}
