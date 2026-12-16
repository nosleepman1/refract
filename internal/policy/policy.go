// Package policy evaluates HTTP security header hygiene, cookie flags, CORS
// posture, and latency/error SLO budgets over recorded traffic tapes.
package policy

import (
	"fmt"
	"strings"
	"time"

	"github.com/nosleepman1/refract/internal/diff"
	"github.com/nosleepman1/refract/internal/schema"
	"github.com/nosleepman1/refract/internal/tape"
)

// Options configures security and SLO policy enforcement thresholds.
type Options struct {
	MaxP95Ms     float64
	MaxErrorRate float64
	RequireCSP   bool
	RequireHSTS  bool
}

const (
	KindMissingHSTS       diff.ChangeKind = "SEC_HSTS_MISSING"
	KindMissingCSP        diff.ChangeKind = "SEC_CSP_MISSING"
	KindMissingNoSniff    diff.ChangeKind = "SEC_NOSNIFF_MISSING"
	KindUnsafeCORS        diff.ChangeKind = "SEC_CORS_WILDCARD_CREDENTIALS"
	KindInsecureCookie    diff.ChangeKind = "SEC_COOKIE_INSECURE"
	KindServerBannerLeak  diff.ChangeKind = "SEC_SERVER_BANNER_LEAK"
	KindSLOP95Exceeded    diff.ChangeKind = "SLO_P95_BUDGET"
	KindSLOErrorRateAbove diff.ChangeKind = "SLO_ERROR_RATE"
)

// Evaluate inspects every exchange in t against security & SLO policies and
// returns a standard diff.Report compatible with all report formatters.
func Evaluate(t *tape.Tape, opts Options) (*diff.Report, error) {
	if t == nil {
		return nil, fmt.Errorf("policy evaluate: nil tape")
	}

	clusterer := schema.NewPathClusterer(3)
	for _, ex := range t.Exchanges {
		clusterer.Add(ex.Request.Path)
	}

	var findings []diff.Finding
	seenFinding := make(map[string]struct{})
	addFinding := func(f diff.Finding) {
		key := string(f.Severity) + "|" + string(f.Kind) + "|" + f.Endpoint + "|" + f.Path
		if _, ok := seenFinding[key]; ok {
			return
		}
		seenFinding[key] = struct{}{}
		findings = append(findings, f)
	}

	endpoints := make(map[string][]tape.Exchange)
	for _, ex := range t.Exchanges {
		tpl, _ := clusterer.Template(ex.Request.Path)
		ep := strings.ToUpper(ex.Request.Method) + " " + tpl
		endpoints[ep] = append(endpoints[ep], ex)
		evaluateSecurityHeaders(ep, ex, opts, addFinding)
	}

	epStats := make([]diff.EndpointComparison, 0, len(endpoints))
	for ep, exs := range endpoints {
		stats := tape.ComputeLatencyStats(exs)
		var epBreak, epWarn, epInfo int
		if opts.MaxP95Ms > 0 && stats.P95Ms > opts.MaxP95Ms {
			addFinding(diff.Finding{
				Severity:  diff.SeverityBreaking,
				Kind:      KindSLOP95Exceeded,
				Endpoint:  ep,
				Baseline:  fmt.Sprintf("<= %.2fms", opts.MaxP95Ms),
				Candidate: fmt.Sprintf("%.2fms", stats.P95Ms),
				Message:   fmt.Sprintf("p95 latency %.2fms exceeds SLO budget %.2fms", stats.P95Ms, opts.MaxP95Ms),
			})
		}

		if opts.MaxErrorRate > 0 && len(exs) > 0 {
			errCount := 0
			for _, ex := range exs {
				if ex.Response.Status >= 500 {
					errCount++
				}
			}
			rate := float64(errCount) / float64(len(exs))
			if rate > opts.MaxErrorRate {
				addFinding(diff.Finding{
					Severity:  diff.SeverityBreaking,
					Kind:      KindSLOErrorRateAbove,
					Endpoint:  ep,
					Baseline:  fmt.Sprintf("<= %.2f%%", opts.MaxErrorRate*100),
					Candidate: fmt.Sprintf("%.2f%%", rate*100),
					Message:   fmt.Sprintf("5xx error rate %.2f%% exceeds SLO budget %.2f%%", rate*100, opts.MaxErrorRate*100),
				})
			}
		}

		for _, f := range findings {
			if f.Endpoint != ep {
				continue
			}
			switch f.Severity {
			case diff.SeverityBreaking:
				epBreak++
			case diff.SeverityWarning:
				epWarn++
			case diff.SeverityInfo:
				epInfo++
			}
		}

		epStats = append(epStats, diff.EndpointComparison{
			Endpoint:        ep,
			BaselineSamples: len(exs),
			BaselineP95Ms:   stats.P95Ms,
			BreakingCount:   epBreak,
			WarningCount:    epWarn,
			InfoCount:       epInfo,
		})
	}

	var breaking, warnings, info int
	for _, f := range findings {
		switch f.Severity {
		case diff.SeverityBreaking:
			breaking++
		case diff.SeverityWarning:
			warnings++
		case diff.SeverityInfo:
			info++
		}
	}

	return &diff.Report{
		GeneratedAt: time.Now().UTC(),
		Summary: diff.Summary{
			TotalFindings:     len(findings),
			Breaking:          breaking,
			Warnings:          warnings,
			Info:              info,
			EndpointsCompared: len(endpoints),
			Passed:            breaking == 0,
		},
		Findings:      findings,
		EndpointStats: epStats,
	}, nil
}

func evaluateSecurityHeaders(ep string, ex tape.Exchange, opts Options, emit func(diff.Finding)) {
	hdrs := ex.Response.Headers
	ct := strings.ToLower(tape.FirstHeader(hdrs, "Content-Type"))

	if tape.FirstHeader(hdrs, "Strict-Transport-Security") == "" {
		sev := diff.SeverityWarning
		if opts.RequireHSTS {
			sev = diff.SeverityBreaking
		}
		emit(diff.Finding{
			Severity: sev,
			Kind:     KindMissingHSTS,
			Endpoint: ep,
			Path:     "header:Strict-Transport-Security",
			Message:  "Strict-Transport-Security header missing on response",
		})
	}

	if (opts.RequireCSP || strings.Contains(ct, "text/html")) && tape.FirstHeader(hdrs, "Content-Security-Policy") == "" {
		sev := diff.SeverityWarning
		if opts.RequireCSP {
			sev = diff.SeverityBreaking
		}
		emit(diff.Finding{
			Severity: sev,
			Kind:     KindMissingCSP,
			Endpoint: ep,
			Path:     "header:Content-Security-Policy",
			Message:  "Content-Security-Policy header missing",
		})
	}

	if !strings.EqualFold(tape.FirstHeader(hdrs, "X-Content-Type-Options"), "nosniff") {
		emit(diff.Finding{
			Severity: diff.SeverityWarning,
			Kind:     KindMissingNoSniff,
			Endpoint: ep,
			Path:     "header:X-Content-Type-Options",
			Message:  "X-Content-Type-Options: nosniff header missing",
		})
	}

	acao := strings.TrimSpace(tape.FirstHeader(hdrs, "Access-Control-Allow-Origin"))
	acac := strings.TrimSpace(tape.FirstHeader(hdrs, "Access-Control-Allow-Credentials"))
	if acao == "*" && strings.EqualFold(acac, "true") {
		emit(diff.Finding{
			Severity: diff.SeverityBreaking,
			Kind:     KindUnsafeCORS,
			Endpoint: ep,
			Path:     "header:Access-Control-Allow-Origin",
			Message:  "CORS wildcard '*' combined with Access-Control-Allow-Credentials: true",
		})
	}

	if xpb := tape.FirstHeader(hdrs, "X-Powered-By"); xpb != "" {
		emit(diff.Finding{
			Severity: diff.SeverityWarning,
			Kind:     KindServerBannerLeak,
			Endpoint: ep,
			Path:     "header:X-Powered-By",
			Message:  fmt.Sprintf("server technology banner leaked via X-Powered-By: %q", xpb),
		})
	} else if srv := tape.FirstHeader(hdrs, "Server"); strings.Contains(srv, "/") {
		emit(diff.Finding{
			Severity: diff.SeverityWarning,
			Kind:     KindServerBannerLeak,
			Endpoint: ep,
			Path:     "header:Server",
			Message:  fmt.Sprintf("detailed Server version banner exposed: %q", srv),
		})
	}

	for k, vals := range hdrs {
		if !strings.EqualFold(k, "Set-Cookie") {
			continue
		}
		for _, cookie := range vals {
			lower := strings.ToLower(cookie)
			if !strings.Contains(lower, "httponly") || !strings.Contains(lower, "secure") {
				emit(diff.Finding{
					Severity: diff.SeverityBreaking,
					Kind:     KindInsecureCookie,
					Endpoint: ep,
					Path:     "header:Set-Cookie",
					Message:  "Set-Cookie missing HttpOnly and/or Secure attribute",
				})
			} else if !strings.Contains(lower, "samesite") {
				emit(diff.Finding{
					Severity: diff.SeverityWarning,
					Kind:     KindInsecureCookie,
					Endpoint: ep,
					Path:     "header:Set-Cookie",
					Message:  "Set-Cookie missing SameSite attribute",
				})
			}
		}
	}
}
