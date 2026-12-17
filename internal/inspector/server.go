// Package inspector provides an embedded, interactive dark-mode Web Inspector
// UI and JSON API for exploring recorded tapes, OpenAPI specs, semantic diffs,
// and Merkle chain proofs.
package inspector

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"strconv"
	"strings"

	"github.com/nosleepman1/refract/internal/codegen"
	"github.com/nosleepman1/refract/internal/diff"
	"github.com/nosleepman1/refract/internal/policy"
	"github.com/nosleepman1/refract/internal/schema"
	"github.com/nosleepman1/refract/internal/tape"
)

//go:embed web/*
var webAssets embed.FS

// Server serves the interactive Web Inspector UI and JSON API.
type Server struct {
	primary   *tape.Tape
	candidate *tape.Tape
	diffOpts  diff.Options
	mux       *http.ServeMux
}

// NewServer builds an inspector Server for primary (and optional candidate diff).
func NewServer(primary, candidate *tape.Tape, diffOpts diff.Options) (*Server, error) {
	if primary == nil {
		return nil, fmt.Errorf("inspector server: nil primary tape")
	}
	s := &Server{
		primary:   primary,
		candidate: candidate,
		diffOpts:  diffOpts,
		mux:       http.NewServeMux(),
	}
	if err := s.registerRoutes(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) registerRoutes() error {
	sub, err := fs.Sub(webAssets, "web")
	if err != nil {
		return fmt.Errorf("embed web assets: %w", err)
	}
	fileSrv := http.FileServer(http.FS(sub))

	s.mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		data, err := fs.ReadFile(sub, "index.html")
		if err != nil {
			http.Error(w, "missing index.html", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(data)
	})

	s.mux.Handle("GET /assets/", http.StripPrefix("/assets/", fileSrv))
	s.mux.HandleFunc("GET /api/summary", s.handleSummary)
	s.mux.HandleFunc("GET /api/exchanges", s.handleExchanges)
	s.mux.HandleFunc("GET /api/exchanges/{seq}", s.handleExchangeDetail)
	s.mux.HandleFunc("GET /api/exchanges/{seq}/curl", s.handleExchangeCurl)
	s.mux.HandleFunc("GET /api/openapi", s.handleOpenAPI)
	s.mux.HandleFunc("GET /api/diff", s.handleDiff)
	s.mux.HandleFunc("GET /api/policy", s.handlePolicy)
	s.mux.HandleFunc("GET /api/codegen", s.handleCodegen)
	s.mux.HandleFunc("POST /api/verify-chain", s.handleVerifyChain)
	return nil
}

// ServeHTTP dispatches HTTP requests to the inspector router.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) handleSummary(w http.ResponseWriter, r *http.Request) {
	audit := tape.Verify(s.primary)
	totalRedactions := 0
	sseCount := 0
	for _, ex := range s.primary.Exchanges {
		totalRedactions += ex.Meta.RedactionsApplied
		if len(ex.Response.StreamChunks) > 0 {
			sseCount++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"header":           s.primary.Header,
		"audit":            audit,
		"total_redactions": totalRedactions,
		"signed":           s.primary.Signature != nil,
		"signature":        s.primary.Signature,
		"sse_count":        sseCount,
	})
}

func (s *Server) handleExchanges(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	method := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("method")))
	statusClass := strings.TrimSpace(r.URL.Query().Get("status"))

	filtered := make([]tape.Exchange, 0, len(s.primary.Exchanges))
	for _, ex := range s.primary.Exchanges {
		if method != "" && strings.ToUpper(ex.Request.Method) != method {
			continue
		}
		if !matchesStatusClass(ex.Response.Status, statusClass) {
			continue
		}
		if q != "" && !matchesQuery(ex, q) {
			continue
		}
		filtered = append(filtered, ex)
	}
	writeJSON(w, http.StatusOK, filtered)
}

func (s *Server) handleExchangeDetail(w http.ResponseWriter, r *http.Request) {
	seqStr := r.PathValue("seq")
	seq, err := strconv.Atoi(seqStr)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid sequence number"})
		return
	}
	for _, ex := range s.primary.Exchanges {
		if ex.Seq == seq {
			writeJSON(w, http.StatusOK, ex)
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "exchange not found"})
}

func (s *Server) handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	doc, err := schema.SynthesizeOpenAPI(s.primary, schema.OpenAPIOptions{IncludeStats: true})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, doc)
}

func (s *Server) handleDiff(w http.ResponseWriter, r *http.Request) {
	if s.candidate == nil {
		writeJSON(w, http.StatusOK, map[string]any{"available": false})
		return
	}
	rep, err := diff.CompareTapes(s.primary, s.candidate, s.diffOpts)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"available": true,
		"report":    rep,
	})
}

func (s *Server) handleVerifyChain(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, tape.Verify(s.primary))
}

func (s *Server) handlePolicy(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var maxP95 float64
	if raw := strings.TrimSpace(q.Get("max_p95_ms")); raw != "" {
		if v, err := strconv.ParseFloat(raw, 64); err == nil {
			maxP95 = v
		}
	}
	rep, err := policy.Evaluate(s.primary, policy.Options{
		MaxP95Ms:    maxP95,
		RequireHSTS: q.Get("require_hsts") == "true",
		RequireCSP:  q.Get("require_csp") == "true",
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleCodegen(w http.ResponseWriter, r *http.Request) {
	lang := strings.TrimSpace(r.URL.Query().Get("lang"))
	if lang == "" {
		lang = codegen.TargetGo
	}
	code, err := codegen.Generate(s.primary, codegen.Options{Target: lang})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"lang": lang,
		"code": string(code),
	})
}

func (s *Server) handleExchangeCurl(w http.ResponseWriter, r *http.Request) {
	seq, err := strconv.Atoi(r.PathValue("seq"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid sequence number"})
		return
	}
	for _, ex := range s.primary.Exchanges {
		if ex.Seq == seq {
			writeJSON(w, http.StatusOK, map[string]any{
				"seq":  seq,
				"curl": buildSingleExchangeCurl(s.primary.Header.Upstream, ex),
			})
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "exchange not found"})
}

func buildSingleExchangeCurl(upstream string, ex tape.Exchange) string {
	base := strings.TrimRight(upstream, "/")
	if base == "" {
		base = "http://localhost:8080"
	}
	fullURL := base + ex.Request.Path
	if ex.Request.RawQuery != "" {
		fullURL += "?" + ex.Request.RawQuery
	}
	var b strings.Builder
	fmt.Fprintf(&b, "curl -i -X %s", ex.Request.Method)
	if ct := tape.FirstHeader(ex.Request.Headers, "Content-Type"); ct != "" {
		fmt.Fprintf(&b, " -H %s", shellSingleQuote("Content-Type: "+ct))
	}
	if body, err := tape.DecodeBody(ex.Request.Body, ex.Request.BodyEncoding); err == nil && len(body) > 0 {
		fmt.Fprintf(&b, " --data %s", shellSingleQuote(string(body)))
	}
	fmt.Fprintf(&b, " %s", shellSingleQuote(fullURL))
	return b.String()
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func matchesStatusClass(status int, class string) bool {
	switch class {
	case "":
		return true
	case "2xx":
		return status >= 200 && status < 300
	case "4xx":
		return status >= 400 && status < 500
	case "5xx":
		return status >= 500 && status < 600
	default:
		return strconv.Itoa(status) == class
	}
}

func matchesQuery(ex tape.Exchange, q string) bool {
	if strings.Contains(strings.ToLower(ex.Request.Path), q) ||
		strings.Contains(strings.ToLower(ex.ID), q) ||
		strings.Contains(strings.ToLower(ex.Request.Body), q) ||
		strings.Contains(strings.ToLower(ex.Response.Body), q) {
		return true
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
