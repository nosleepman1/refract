// Package replay implements multi-tier semantic request matching and an
// offline deterministic HTTP replay server with seeded chaos injection.
package replay

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"

	"github.com/nosleepman1/refract/internal/canonical"
	"github.com/nosleepman1/refract/internal/schema"
	"github.com/nosleepman1/refract/internal/tape"
)

// MatchMode controls how repeated calls to the same endpoint are resolved.
type MatchMode string

const (
	ModeSequential MatchMode = "sequential"
	ModeStateless  MatchMode = "stateless"
)

// MatchOptions configures request matching tolerances and scoring.
type MatchOptions struct {
	Mode        MatchMode
	IgnorePaths []string
	IgnoreQuery []string
	MinScore    float64
	Cycle       bool
}

// MismatchDiagnostic explains why an incoming request missed and highlights the
// closest recorded exchange.
type MismatchDiagnostic struct {
	ClosestSeq  int      `json:"closest_seq,omitempty"`
	ClosestPath string   `json:"closest_path,omitempty"`
	Score       float64  `json:"score"`
	Reasons     []string `json:"reasons"`
}

// MatchResult describes the outcome of matching an inbound request against a tape.
type MatchResult struct {
	Matched     bool                `json:"matched"`
	Exchange    *tape.Exchange      `json:"exchange,omitempty"`
	Tier        string              `json:"tier"`
	Score       float64             `json:"score"`
	Diagnostics *MismatchDiagnostic `json:"diagnostics,omitempty"`
}

// Matcher resolves inbound HTTP requests against recorded exchanges using
// exact canonical digests first, then structural path + payload similarity.
type Matcher struct {
	mu        sync.Mutex
	exchanges []tape.Exchange
	opts      MatchOptions
	clusterer *schema.PathClusterer
	used      map[int]bool
}

// NewMatcher builds a Matcher over t using opts.
func NewMatcher(t *tape.Tape, opts MatchOptions) *Matcher {
	if opts.Mode == "" {
		opts.Mode = ModeSequential
	}
	if opts.MinScore <= 0 {
		opts.MinScore = 0.75
	}
	cl := schema.NewPathClusterer(3)
	var exs []tape.Exchange
	if t != nil {
		exs = append([]tape.Exchange(nil), t.Exchanges...)
		for _, ex := range exs {
			cl.Add(ex.Request.Path)
		}
	}
	return &Matcher{
		exchanges: exs,
		opts:      opts,
		clusterer: cl,
		used:      make(map[int]bool),
	}
}

// Match finds the best recorded exchange matching an inbound HTTP request.
func (m *Matcher) Match(method, rawPath, rawQuery string, body []byte) MatchResult {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.exchanges) == 0 {
		return MatchResult{
			Matched: false,
			Tier:    "none",
			Diagnostics: &MismatchDiagnostic{
				Reasons: []string{"tape contains zero recorded exchanges"},
			},
		}
	}

	normQuery := canonical.NormalizeQuery(rawQuery, m.opts.IgnoreQuery)
	reqHash := m.canonicalBodyHash(body)
	reqTpl, _ := m.clusterer.Template(rawPath)
	reqKeys := extractJSONKeys(body, m.opts.IgnorePaths)
	reqQKeys := queryKeySet(normQuery)

	// Tier 1: exact canonical match.
	if idx := m.findExact(method, rawPath, normQuery, reqHash); idx >= 0 {
		if m.opts.Mode == ModeSequential {
			m.used[idx] = true
		}
		ex := m.exchanges[idx]
		return MatchResult{
			Matched:  true,
			Exchange: &ex,
			Tier:     "exact",
			Score:    1.0,
		}
	}

	// Tier 2: structural path-template + payload/query key Jaccard similarity.
	bestIdx := -1
	bestScore := -1.0
	var bestReasons []string

	for i, ex := range m.exchanges {
		if m.opts.Mode == ModeSequential && m.used[i] {
			continue
		}
		score, reasons := m.structuralScore(ex, method, rawPath, reqTpl, reqQKeys, reqKeys)
		if score > bestScore {
			bestScore = score
			bestIdx = i
			bestReasons = reasons
		}
	}

	if bestIdx >= 0 && bestScore >= m.opts.MinScore {
		if m.opts.Mode == ModeSequential {
			m.used[bestIdx] = true
		}
		ex := m.exchanges[bestIdx]
		return MatchResult{
			Matched:  true,
			Exchange: &ex,
			Tier:     "structural",
			Score:    bestScore,
		}
	}

	// If sequential mode exhausted all matching entries and Cycle is enabled, reset and retry once.
	if m.opts.Mode == ModeSequential && m.opts.Cycle && len(m.used) > 0 {
		m.used = make(map[int]bool)
		m.mu.Unlock()
		res := m.Match(method, rawPath, rawQuery, body)
		m.mu.Lock()
		return res
	}

	diag := &MismatchDiagnostic{
		Score:   max(0, bestScore),
		Reasons: bestReasons,
	}
	if bestIdx >= 0 {
		diag.ClosestSeq = m.exchanges[bestIdx].Seq
		diag.ClosestPath = m.exchanges[bestIdx].Request.Method + " " + m.exchanges[bestIdx].Request.Path
	} else if len(diag.Reasons) == 0 {
		diag.Reasons = []string{"all matching exchanges already consumed in sequential mode"}
	}
	return MatchResult{
		Matched:     false,
		Tier:        "none",
		Score:       max(0, bestScore),
		Diagnostics: diag,
	}
}

func (m *Matcher) findExact(method, path, normQuery, reqHash string) int {
	upperMethod := strings.ToUpper(method)
	for i, ex := range m.exchanges {
		if m.opts.Mode == ModeSequential && m.used[i] {
			continue
		}
		if strings.ToUpper(ex.Request.Method) != upperMethod || ex.Request.Path != path {
			continue
		}
		exQuery := canonical.NormalizeQuery(ex.Request.RawQuery, m.opts.IgnoreQuery)
		if exQuery != normQuery {
			continue
		}
		exBody, err := tape.DecodeBody(ex.Request.Body, ex.Request.BodyEncoding)
		if err != nil {
			continue
		}
		if m.canonicalBodyHash(exBody) == reqHash {
			return i
		}
	}
	return -1
}

func (m *Matcher) structuralScore(ex tape.Exchange, method, rawPath, reqTpl string, reqQKeys, reqKeys map[string]struct{}) (float64, []string) {
	if !strings.EqualFold(ex.Request.Method, method) {
		return 0, []string{fmt.Sprintf("method mismatch: expected %s, got %s", ex.Request.Method, method)}
	}
	exTpl, _ := m.clusterer.Template(ex.Request.Path)
	var reasons []string
	pathScore := 0.0
	switch {
	case ex.Request.Path == rawPath:
		pathScore = 1.0
	case exTpl == reqTpl:
		pathScore = 0.85
	default:
		return 0.1, []string{fmt.Sprintf("path mismatch: expected %s (template %s), got %s", ex.Request.Path, exTpl, rawPath)}
	}

	exQ := canonical.NormalizeQuery(ex.Request.RawQuery, m.opts.IgnoreQuery)
	qScore := jaccard(reqQKeys, queryKeySet(exQ))
	if qScore < 1.0 {
		reasons = append(reasons, fmt.Sprintf("query keys similarity %.2f", qScore))
	}

	exBody, _ := tape.DecodeBody(ex.Request.Body, ex.Request.BodyEncoding)
	exKeys := extractJSONKeys(exBody, m.opts.IgnorePaths)
	bScore := jaccard(reqKeys, exKeys)
	if bScore < 1.0 {
		reasons = append(reasons, fmt.Sprintf("body field similarity %.2f", bScore))
	}

	total := 0.50*pathScore + 0.20*qScore + 0.30*bScore
	return total, reasons
}

func (m *Matcher) canonicalBodyHash(body []byte) string {
	if len(body) == 0 {
		return canonical.HashBytes(nil)
	}
	if h, err := canonical.HashJSON(body, m.opts.IgnorePaths); err == nil {
		return h
	}
	return canonical.HashBytes(body)
}

func extractJSONKeys(body []byte, ignorePaths []string) map[string]struct{} {
	keys := make(map[string]struct{})
	if len(body) == 0 {
		return keys
	}
	v, err := canonical.Parse(body)
	if err != nil {
		return keys
	}
	v = canonical.PruneValue(v, ignorePaths)
	collectKeys("$", v, keys)
	return keys
}

func collectKeys(prefix string, v any, out map[string]struct{}) {
	switch node := v.(type) {
	case map[string]any:
		klist := make([]string, 0, len(node))
		for k := range node {
			klist = append(klist, k)
		}
		sort.Strings(klist)
		for _, k := range klist {
			p := prefix + "." + k
			out[p] = struct{}{}
			collectKeys(p, node[k], out)
		}
	case []any:
		for _, item := range node {
			collectKeys(prefix+"[*]", item, out)
		}
	}
}

func queryKeySet(normQuery string) map[string]struct{} {
	out := make(map[string]struct{})
	if normQuery == "" {
		return out
	}
	vals, err := url.ParseQuery(normQuery)
	if err != nil {
		return out
	}
	for k := range vals {
		out[k] = struct{}{}
	}
	return out
}

func jaccard(a, b map[string]struct{}) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 1.0
	}
	if len(a) == 0 || len(b) == 0 {
		return 0.0
	}
	inter := 0
	for k := range a {
		if _, ok := b[k]; ok {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 1.0
	}
	return float64(inter) / float64(union)
}

// MatchHTTPRequest is a convenience helper extracting fields from *http.Request.
func MatchHTTPRequest(m *Matcher, r *http.Request, body []byte) MatchResult {
	return m.Match(r.Method, r.URL.Path, r.URL.RawQuery, body)
}
