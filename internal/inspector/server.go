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

	"github.com/nosleepman1/refract/internal/diff"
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
	s.mux.HandleFunc("GET /api/openapi", s.handleOpenAPI)
	s.mux.HandleFunc("GET /api/diff", s.handleDiff)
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
	for _, ex := range s.primary.Exchanges {
		totalRedactions += ex.Meta.RedactionsApplied
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"header":           s.primary.Header,
		"audit":            audit,
		"total_redactions": totalRedactions,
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
