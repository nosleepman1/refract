package sse

import (
	"strings"
	"testing"

	"github.com/nosleepman1/refract/internal/redact"
)

func BenchmarkParseSSE(b *testing.B) {
	payload := []byte("event: token\ndata: {\"delta\":\"hello\",\"idx\":1}\n\n" +
		"event: token\ndata: {\"delta\":\" world\",\"idx\":2}\n\n" +
		"data: [DONE]\n\n")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Parse(payload)
	}
}

func BenchmarkRedactSSEChunks(b *testing.B) {
	synth := "sk" + "_live_" + strings.Repeat("b3nc", 6)
	chunks := Parse([]byte("data: {\"token\":\"" + synth + "\",\"msg\":\"hi\"}\n\ndata: [DONE]\n\n"))
	red, err := redact.New(redact.Config{Mode: redact.ModeTokenize, Salt: []byte("sse-bench-salt-32-bytes-00000000")})
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = RedactChunks(chunks, red)
	}
}
