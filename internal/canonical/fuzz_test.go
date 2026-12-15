package canonical

import (
	"bytes"
	"encoding/json"
	"testing"
)

func FuzzNormalizeJSON(f *testing.F) {
	f.Add(`{"b":2,"a":1,"ts":"2026-12-15"}`)
	f.Add(`{"items":[{"id":1,"name":"x"},{"id":2,"name":"y"}]}`)
	f.Add(`[]`)
	f.Add(`"hello"`)

	f.Fuzz(func(t *testing.T, input string) {
		norm1, err := NormalizeJSON([]byte(input), []string{"$.ts", "$.items[*].id"})
		if err != nil {
			return
		}
		if !json.Valid(norm1) {
			t.Fatalf("NormalizeJSON produced invalid JSON: %s", norm1)
		}
		// Idempotence: normalizing canonical JSON again must yield identical bytes.
		norm2, err := NormalizeJSON(norm1, []string{"$.ts", "$.items[*].id"})
		if err != nil {
			t.Fatalf("second NormalizeJSON failed: %v", err)
		}
		if !bytes.Equal(norm1, norm2) {
			t.Fatalf("NormalizeJSON not idempotent:\n1: %s\n2: %s", norm1, norm2)
		}
	})
}

func BenchmarkMarshal(b *testing.B) {
	payload := map[string]any{
		"user":  map[string]any{"id": "u_123", "email": "bench@example.com", "active": true},
		"items": []any{map[string]any{"sku": "A1", "qty": 2}, map[string]any{"sku": "B2", "qty": 5}},
		"total": 199.95,
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Marshal(payload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkNormalizeJSON(b *testing.B) {
	raw := []byte(`{"z":1,"timestamp":"2026-12-15T00:00:00Z","items":[{"id":"1","price":10},{"id":"2","price":20}],"a":{"nested":true}}`)
	ignore := []string{"$..timestamp", "$.items[*].id"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := NormalizeJSON(raw, ignore); err != nil {
			b.Fatal(err)
		}
	}
}
