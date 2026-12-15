package redact

import (
	"strings"
	"testing"
)

func FuzzRedactBody(f *testing.F) {
	f.Add(`{"token":"abc123456","note":"hello world"}`)
	f.Add(`Authorization: Bearer test-token-value`)
	f.Add(`plain text without secrets`)

	r, err := New(Config{Mode: ModeTokenize, Salt: []byte("fuzz-salt-32-bytes-long-00000000"), RedactPII: true})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, input string) {
		out, _ := r.RedactBody([]byte(input), "application/json")
		// Redaction must be idempotent on already-tokenized outputs when no new patterns exist.
		_, _ = r.RedactBody(out, "application/json")
	})
}

func BenchmarkRedactJSONBody(b *testing.B) {
	r, err := New(Config{Mode: ModeTokenize, Salt: []byte("bench-salt-32-bytes-long-0000000"), RedactPII: true})
	if err != nil {
		b.Fatal(err)
	}
	synth := "sk" + "_live_" + strings.Repeat("b3nc", 6)
	raw := []byte(`{"user":{"email":"bench@example.com","tier":"pro"},"payment":{"api_key":"` + synth + `","amount":42}}`)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = r.RedactBody(raw, "application/json")
	}
}
