// Package verify replays recorded traffic tapes concurrently against a live
// target HTTP service and produces differential contract and latency reports.
package verify

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/nosleepman1/refract/internal/diff"
	"github.com/nosleepman1/refract/internal/schema"
	"github.com/nosleepman1/refract/internal/tape"
)

// Options configures live contract verification against Target.
type Options struct {
	Target       *url.URL
	Concurrency  int
	Timeout      time.Duration
	ExtraHeaders map[string]string
	DiffOpts     diff.Options
}

// Runner executes recorded exchanges against a live HTTP target.
type Runner struct {
	opts   Options
	client *http.Client
}

// NewRunner creates a Runner validated for opts.Target.
func NewRunner(opts Options) (*Runner, error) {
	if opts.Target == nil {
		return nil, fmt.Errorf("verify runner: nil target URL")
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	return &Runner{
		opts:   opts,
		client: &http.Client{Timeout: opts.Timeout},
	}, nil
}

// Run replays every exchange in t against Target concurrently and returns a
// structured diff.Report comparing live responses against recorded baselines.
func (r *Runner) Run(ctx context.Context, t *tape.Tape) (*diff.Report, error) {
	if t == nil {
		return nil, fmt.Errorf("verify run: nil tape")
	}

	clusterer := schema.NewPathClusterer(3)
	for _, ex := range t.Exchanges {
		clusterer.Add(ex.Request.Path)
	}

	n := len(t.Exchanges)
	liveExchanges := make([]tape.Exchange, n)
	var firstErr error
	var errMu sync.Mutex

	sem := make(chan struct{}, r.opts.Concurrency)
	var wg sync.WaitGroup

	for i, ex := range t.Exchanges {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(idx int, baseline tape.Exchange) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}

			live, err := r.executeOne(ctx, baseline)
			if err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				errMu.Unlock()
				live = tape.Exchange{
					Seq:        baseline.Seq,
					Request:    baseline.Request,
					DurationMs: 0,
					Response: tape.ResponseRecord{
						Status: http.StatusBadGateway,
					},
				}
			}
			liveExchanges[idx] = live
		}(i, ex)
	}
	wg.Wait()

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if firstErr != nil && n == 0 {
		return nil, firstErr
	}

	candTape := &tape.Tape{
		Header:    t.Header,
		Exchanges: liveExchanges,
	}
	rep, err := diff.CompareTapes(t, candTape, r.opts.DiffOpts)
	if err != nil {
		return nil, err
	}
	rep.CandidateFile = r.opts.Target.String()
	return rep, nil
}

func (r *Runner) executeOne(ctx context.Context, baseline tape.Exchange) (tape.Exchange, error) {
	target := *r.opts.Target
	target.Path = singleJoiningSlash(r.opts.Target.Path, baseline.Request.Path)
	target.RawQuery = baseline.Request.RawQuery

	bodyBytes, err := tape.DecodeBody(baseline.Request.Body, baseline.Request.BodyEncoding)
	if err != nil {
		return tape.Exchange{}, fmt.Errorf("decode request body seq %d: %w", baseline.Seq, err)
	}

	req, err := http.NewRequestWithContext(ctx, baseline.Request.Method, target.String(), bytes.NewReader(bodyBytes))
	if err != nil {
		return tape.Exchange{}, fmt.Errorf("build request seq %d: %w", baseline.Seq, err)
	}

	for k, vals := range baseline.Request.Headers {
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
	elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil {
		return tape.Exchange{}, fmt.Errorf("send request seq %d: %w", baseline.Seq, err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return tape.Exchange{}, fmt.Errorf("read response seq %d: %w", baseline.Seq, err)
	}

	bStr, bEnc, bSum := tape.EncodeBody(respBody)
	return tape.Exchange{
		Seq:        baseline.Seq,
		Timestamp:  start.UTC(),
		DurationMs: elapsedMs,
		Request:    baseline.Request,
		Response: tape.ResponseRecord{
			Status:       resp.StatusCode,
			Headers:      tape.CloneHeaders(resp.Header),
			Body:         bStr,
			BodyEncoding: bEnc,
			BodyBytes:    len(respBody),
			BodySHA256:   bSum,
		},
	}, nil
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
