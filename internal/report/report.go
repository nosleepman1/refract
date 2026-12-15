// Package report formats differential contract and verification reports into
// Terminal, JSON, Markdown, JUnit XML, and SARIF 2.1.0 outputs.
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/nosleepman1/refract/internal/diff"
)

const (
	FormatTerminal = "terminal"
	FormatJSON     = "json"
	FormatMarkdown = "markdown"
	FormatJUnit    = "junit"
	FormatSARIF    = "sarif"
)

// RenderDiff serializes rep in the requested format.
func RenderDiff(rep *diff.Report, format string, noColor bool) ([]byte, error) {
	if rep == nil {
		return nil, fmt.Errorf("render diff: nil report")
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", FormatTerminal:
		return renderTerminal(rep, noColor), nil
	case FormatJSON:
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("marshal json report: %w", err)
		}
		return append(b, '\n'), nil
	case FormatMarkdown:
		return renderMarkdown(rep), nil
	case FormatJUnit:
		return renderJUnit(rep)
	case FormatSARIF:
		return renderSARIF(rep)
	default:
		return nil, fmt.Errorf("unknown report format %q (valid: terminal, json, markdown, junit, sarif)", format)
	}
}

func renderTerminal(rep *diff.Report, noColor bool) []byte {
	var b strings.Builder
	statusBadge := colorize("[PASS]", "\x1b[32m", noColor)
	if !rep.Summary.Passed {
		statusBadge = colorize("[FAIL]", "\x1b[31m", noColor)
	}

	fmt.Fprintf(&b, "%s Differential Contract Report\n", statusBadge)
	fmt.Fprintf(&b, "Endpoints: %d | Breaking: %d | Warnings: %d | Info: %d\n",
		rep.Summary.EndpointsCompared,
		rep.Summary.Breaking,
		rep.Summary.Warnings,
		rep.Summary.Info,
	)
	if len(rep.Findings) == 0 {
		b.WriteString("No contract or latency divergences detected.\n")
		return []byte(b.String())
	}

	b.WriteString("\nFindings:\n")
	for _, f := range rep.Findings {
		badge := severityBadge(f.Severity, noColor)
		loc := f.Endpoint
		if f.Path != "" {
			loc += " " + f.Path
		}
		fmt.Fprintf(&b, "  %s %-18s %s -- %s\n", badge, f.Kind, loc, f.Message)
	}

	if len(rep.EndpointStats) > 0 {
		b.WriteString("\nEndpoint Latency (p95 ms):\n")
		for _, es := range rep.EndpointStats {
			fmt.Fprintf(&b, "  %-34s base=%6.2fms  cand=%6.2fms  (breaking=%d warn=%d info=%d)\n",
				es.Endpoint, es.BaselineP95Ms, es.CandidateP95Ms,
				es.BreakingCount, es.WarningCount, es.InfoCount)
		}
	}
	return []byte(b.String())
}

func renderMarkdown(rep *diff.Report) []byte {
	var b bytes.Buffer
	verdict := "PASS"
	if !rep.Summary.Passed {
		verdict = "FAIL"
	}
	fmt.Fprintf(&b, "# Refract Contract Diff Report (%s)\n\n", verdict)
	fmt.Fprintf(&b, "| Metric | Value |\n|---|---:|\n")
	fmt.Fprintf(&b, "| Endpoints Compared | %d |\n", rep.Summary.EndpointsCompared)
	fmt.Fprintf(&b, "| Breaking | %d |\n", rep.Summary.Breaking)
	fmt.Fprintf(&b, "| Warnings | %d |\n", rep.Summary.Warnings)
	fmt.Fprintf(&b, "| Info | %d |\n\n", rep.Summary.Info)

	if len(rep.Findings) == 0 {
		b.WriteString("No contract or latency divergences detected.\n")
		return b.Bytes()
	}

	b.WriteString("## Findings\n\n")
	b.WriteString("| Severity | Kind | Endpoint | Path | Message |\n")
	b.WriteString("|---|---|---|---|---|\n")
	for _, f := range rep.Findings {
		fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | `%s` | %s |\n",
			f.Severity, f.Kind, escapeMD(f.Endpoint), escapeMD(f.Path), escapeMD(f.Message))
	}
	return b.Bytes()
}

func severityBadge(sev diff.Severity, noColor bool) string {
	switch sev {
	case diff.SeverityBreaking:
		return colorize("[BREAKING]", "\x1b[31m", noColor)
	case diff.SeverityWarning:
		return colorize("[WARNING] ", "\x1b[33m", noColor)
	default:
		return colorize("[INFO]    ", "\x1b[36m", noColor)
	}
}

func colorize(text, ansi string, noColor bool) string {
	if noColor {
		return text
	}
	return ansi + text + "\x1b[0m"
}

func escapeMD(s string) string {
	return strings.ReplaceAll(s, "|", "\\|")
}
