package schema

import (
	"fmt"
	"testing"
)

func BenchmarkInferAndMerge(b *testing.B) {
	p1 := []byte(`{"id":"550e8400-e29b-41d4-a716-446655440000","total":100,"tags":["a","b"],"meta":{"region":"us"}}`)
	p2 := []byte(`{"id":"660e8400-e29b-41d4-a716-446655440001","total":100.5,"tags":["c"],"meta":{"region":"eu"},"tier":"pro"}`)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		n1, err := InferJSON(p1)
		if err != nil {
			b.Fatal(err)
		}
		n2, err := InferJSON(p2)
		if err != nil {
			b.Fatal(err)
		}
		merged := Merge(n1, n2)
		_ = ToJSONSchema(merged)
	}
}

func BenchmarkPathClusterer(b *testing.B) {
	paths := make([]string, 50)
	for i := range paths {
		paths[i] = fmt.Sprintf("/v1/orders/%d/items/%d", i+1, (i%5)+1)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cl := NewPathClusterer(3)
		for _, p := range paths {
			cl.Add(p)
		}
		_, _ = cl.Template("/v1/orders/42/items/3")
	}
}
