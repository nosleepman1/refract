package bench

import (
	"fmt"
	"html"
	"strings"
)

// RenderTerminal formats a clean ASCII summary and sparkline histogram of res.
func RenderTerminal(res *Result) []byte {
	if res == nil {
		return nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[refract bench] Target: %s\n", res.Target)
	fmt.Fprintf(&b, "Requests: %d (ok=%d fail=%d) | Duration: %.2fs | Throughput: %.1f req/s\n",
		res.TotalRequests, res.Succeeded, res.Failed, res.DurationSec, res.ActualRPS)
	fmt.Fprintf(&b, "Latency (ms): min=%.2f p50=%.2f p90=%.2f p95=%.2f p99=%.2f p99.9=%.2f max=%.2f\n",
		res.MinMs, res.P50Ms, res.P90Ms, res.P95Ms, res.P99Ms, res.P999Ms, res.MaxMs)

	if len(res.Buckets) > 0 {
		maxCount := 1
		for _, bk := range res.Buckets {
			if bk.Count > maxCount {
				maxCount = bk.Count
			}
		}
		b.WriteString("\nLatency Distribution:\n")
		for _, bk := range res.Buckets {
			barLen := (bk.Count * 24) / maxCount
			if bk.Count > 0 && barLen == 0 {
				barLen = 1
			}
			fmt.Fprintf(&b, "  %6.2f-%6.2fms | %-24s | %d\n",
				bk.LowerMs, bk.UpperMs, strings.Repeat("#", barLen), bk.Count)
		}
	}

	if len(res.Endpoints) > 0 {
		b.WriteString("\nPer-Endpoint Percentiles:\n")
		for _, ep := range res.Endpoints {
			fmt.Fprintf(&b, "  %-32s n=%-4d err=%-3d p50=%6.2fms p95=%6.2fms p99=%6.2fms\n",
				ep.Endpoint, ep.Count, ep.Errors, ep.P50Ms, ep.P95Ms, ep.P99Ms)
		}
	}
	return []byte(b.String())
}

// RenderSVG generates a self-contained dark-mode SVG latency histogram chart.
func RenderSVG(res *Result) []byte {
	if res == nil {
		return nil
	}
	const (
		width  = 720
		height = 320
		padX   = 48
		chartH = 170
		baseY  = 255
	)

	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">`, width, height, width, height)
	b.WriteString(`<rect width="100%" height="100%" fill="#0A0A0C" rx="10"/>`)
	b.WriteString(`<rect x="16" y="16" width="688" height="288" fill="#121216" stroke="rgba(255,255,255,0.08)" rx="8"/>`)
	fmt.Fprintf(&b, `<text x="32" y="44" fill="#F4F4F6" font-family="ui-monospace,monospace" font-size="14" font-weight="700">refract bench — %s</text>`,
		html.EscapeString(res.Target))
	fmt.Fprintf(&b, `<text x="32" y="64" fill="#9A9AA6" font-family="ui-monospace,monospace" font-size="12">n=%d | %.1f req/s | p50=%.2fms | p95=%.2fms | p99=%.2fms | p99.9=%.2fms</text>`,
		res.TotalRequests, res.ActualRPS, res.P50Ms, res.P95Ms, res.P99Ms, res.P999Ms)

	n := len(res.Buckets)
	if n > 0 {
		maxCount := 1
		for _, bk := range res.Buckets {
			if bk.Count > maxCount {
				maxCount = bk.Count
			}
		}
		availW := width - 2*padX
		slotW := float64(availW) / float64(n)
		barW := slotW * 0.72

		for i, bk := range res.Buckets {
			barH := (float64(bk.Count) / float64(maxCount)) * float64(chartH)
			if bk.Count > 0 && barH < 3 {
				barH = 3
			}
			x := float64(padX) + float64(i)*slotW + (slotW-barW)/2
			y := float64(baseY) - barH
			fmt.Fprintf(&b, `<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" fill="#38BDF8" rx="3"/>`,
				x, y, barW, barH)
			fmt.Fprintf(&b, `<text x="%.1f" y="274" text-anchor="middle" fill="#9A9AA6" font-family="ui-monospace,monospace" font-size="10">%.1f</text>`,
				x+barW/2, bk.UpperMs)
			if bk.Count > 0 {
				fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" text-anchor="middle" fill="#F4F4F6" font-family="ui-monospace,monospace" font-size="10">%d</text>`,
					x+barW/2, y-5, bk.Count)
			}
		}
	}

	b.WriteString(`<text x="32" y="294" fill="#9A9AA6" font-family="ui-monospace,monospace" font-size="10">Latency Upper Bound (ms)</text>`)
	b.WriteString(`</svg>` + "\n")
	return []byte(b.String())
}
