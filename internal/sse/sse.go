// Package sse parses, DLP-redacts, formats, and replays Server-Sent Events
// (text/event-stream) streams chunk-by-chunk with preserved inter-frame timing.
package sse

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/nosleepman1/refract/internal/redact"
	"github.com/nosleepman1/refract/internal/tape"
)

// IsEventStream returns true if contentType indicates Server-Sent Events.
func IsEventStream(contentType string) bool {
	return strings.Contains(strings.ToLower(contentType), "text/event-stream")
}

// Parse splits a raw SSE payload into structured StreamChunk frames.
func Parse(raw []byte) []tape.StreamChunk {
	if len(raw) == 0 {
		return nil
	}
	norm := strings.ReplaceAll(string(raw), "\r\n", "\n")
	blocks := strings.Split(norm, "\n\n")
	chunks := make([]tape.StreamChunk, 0, len(blocks))

	for _, blk := range blocks {
		if strings.TrimSpace(blk) == "" {
			continue
		}
		var chunk tape.StreamChunk
		var dataLines []string
		hasField := false

		for _, line := range strings.Split(blk, "\n") {
			if line == "" || strings.HasPrefix(line, ":") {
				continue
			}
			field, val, found := strings.Cut(line, ":")
			if !found {
				continue
			}
			val = strings.TrimPrefix(val, " ")
			hasField = true
			switch field {
			case "event":
				chunk.Event = val
			case "id":
				chunk.ID = val
			case "data":
				dataLines = append(dataLines, val)
			}
		}
		if !hasField {
			continue
		}
		chunk.Data = strings.Join(dataLines, "\n")
		chunks = append(chunks, chunk)
	}
	return chunks
}

// FormatChunk serializes a single StreamChunk back into SSE wire bytes.
func FormatChunk(c tape.StreamChunk) []byte {
	var b bytes.Buffer
	if c.ID != "" {
		b.WriteString("id: ")
		b.WriteString(c.ID)
		b.WriteByte('\n')
	}
	if c.Event != "" {
		b.WriteString("event: ")
		b.WriteString(c.Event)
		b.WriteByte('\n')
	}
	for _, line := range strings.Split(c.Data, "\n") {
		b.WriteString("data: ")
		b.WriteString(line)
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	return b.Bytes()
}

// FormatAll serializes a slice of StreamChunks into a single SSE body buffer.
func FormatAll(chunks []tape.StreamChunk) []byte {
	var b bytes.Buffer
	for _, c := range chunks {
		b.Write(FormatChunk(c))
	}
	return b.Bytes()
}

// RedactChunks returns a new slice of StreamChunks with secrets/PII scrubbed
// from each frame's Data using r, plus the total redactions applied.
func RedactChunks(chunks []tape.StreamChunk, r *redact.Redactor) ([]tape.StreamChunk, int) {
	if len(chunks) == 0 || r == nil || r.Mode() == redact.ModeOff {
		out := make([]tape.StreamChunk, len(chunks))
		copy(out, chunks)
		return out, 0
	}

	out := make([]tape.StreamChunk, len(chunks))
	total := 0
	for i, c := range chunks {
		clean := c
		if c.Data != "" && c.Data != "[DONE]" {
			scrubbed, n := r.RedactBody([]byte(c.Data), "application/json")
			if n > 0 {
				clean.Data = string(scrubbed)
				total += n
			}
		}
		out[i] = clean
	}
	return out, total
}

// ReplayOptions controls chunk-by-chunk SSE replay timing and truncation.
type ReplayOptions struct {
	RespectTiming bool
	MaxChunks     int
}

// ReplayStream writes chunks sequentially to w, flushing after each frame, and
// returns the number of chunks emitted.
func ReplayStream(ctx context.Context, w http.ResponseWriter, chunks []tape.StreamChunk, opts ReplayOptions) (int, error) {
	flusher, _ := w.(http.Flusher)
	limit := len(chunks)
	if opts.MaxChunks > 0 && opts.MaxChunks < limit {
		limit = opts.MaxChunks
	}

	sent := 0
	for i := 0; i < limit; i++ {
		if ctx.Err() != nil {
			return sent, ctx.Err()
		}
		c := chunks[i]
		if opts.RespectTiming && c.DeltaMs > 0 {
			d := time.Duration(c.DeltaMs * float64(time.Millisecond))
			timer := time.NewTimer(d)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return sent, ctx.Err()
			}
		}
		if _, err := w.Write(FormatChunk(c)); err != nil {
			return sent, err
		}
		if flusher != nil {
			flusher.Flush()
		}
		sent++
	}
	return sent, nil
}
