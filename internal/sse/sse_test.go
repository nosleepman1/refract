package sse

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nosleepman1/refract/internal/redact"
	"github.com/nosleepman1/refract/internal/tape"
)

func TestParseFormatAndRedactSSE(t *testing.T) {
	synthSecret := "sk" + "_live_" + strings.Repeat("sse8", 6)
	raw := ": keepalive\n\n" +
		"id: evt-1\nevent: token\ndata: {\"delta\":\"hello\",\"key\":\"" + synthSecret + "\"}\n\n" +
		"data: line1\ndata: line2\n\n" +
		"data: [DONE]\n\n"

	if !IsEventStream("text/event-stream; charset=utf-8") || IsEventStream("application/json") {
		t.Fatal("unexpected IsEventStream classification")
	}

	chunks := Parse([]byte(raw))
	if len(chunks) != 3 {
		t.Fatalf("expected 3 SSE chunks, got %d: %+v", len(chunks), chunks)
	}
	if chunks[0].ID != "evt-1" || chunks[0].Event != "token" {
		t.Errorf("unexpected chunk 0 metadata: %+v", chunks[0])
	}
	if chunks[1].Data != "line1\nline2" {
		t.Errorf("expected multiline data preserved, got %q", chunks[1].Data)
	}
	if chunks[2].Data != "[DONE]" {
		t.Errorf("expected [DONE], got %q", chunks[2].Data)
	}

	red, _ := redact.New(redact.Config{Mode: redact.ModeTokenize, Salt: []byte("sse-salt-32-bytes-long-000000000")})
	cleanChunks, n := RedactChunks(chunks, red)
	if n < 1 {
		t.Fatalf("expected >= 1 redaction in SSE chunks, got %d", n)
	}
	formatted := string(FormatAll(cleanChunks))
	if strings.Contains(formatted, synthSecret) || !strings.Contains(formatted, "data: [DONE]") {
		t.Fatalf("SSE redaction or formatting failed:\n%s", formatted)
	}
}

func TestReplayStreamMaxChunksAndCancel(t *testing.T) {
	chunks := []tape.StreamChunk{
		{DeltaMs: 1, Data: `{"token":"a"}`},
		{DeltaMs: 1, Data: `{"token":"b"}`},
		{DeltaMs: 1, Data: `{"token":"c"}`},
	}

	rec := httptest.NewRecorder()
	sent, err := ReplayStream(context.Background(), rec, chunks, ReplayOptions{
		RespectTiming: true,
		MaxChunks:     2,
	})
	if err != nil || sent != 2 || !rec.Flushed {
		t.Fatalf("expected 2 flushed chunks, got sent=%d flushed=%v err=%v", sent, rec.Flushed, err)
	}
	if strings.Contains(rec.Body.String(), `"c"`) {
		t.Fatalf("MaxChunks=2 should truncate chunk 3: %s", rec.Body.String())
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rec2 := httptest.NewRecorder()
	sent2, err2 := ReplayStream(ctx, rec2, chunks, ReplayOptions{})
	if err2 == nil || sent2 != 0 {
		t.Fatalf("expected immediate cancel error, got sent=%d err=%v", sent2, err2)
	}
}
