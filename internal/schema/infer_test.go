package schema

import (
	"reflect"
	"testing"
)

func TestDetectStringFormat(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"550e8400-e29b-41d4-a716-446655440000", "uuid"},
		{"2026-12-15T19:00:00Z", "date-time"},
		{"2026-12-15", "date"},
		{"alice@example.com", "email"},
		{"https://api.example.com/v1", "uri"},
		{"192.168.1.42", "ipv4"},
		{"plain-text", ""},
	}
	for _, tt := range tests {
		if got := DetectStringFormat(tt.in); got != tt.want {
			t.Errorf("DetectStringFormat(%q) = %q; want %q", tt.in, got, tt.want)
		}
	}
}

func TestInferAndMergeLattice(t *testing.T) {
	s1, err := InferJSON([]byte(`{
		"id": "550e8400-e29b-41d4-a716-446655440000",
		"amount": 100,
		"email": "alice@example.com",
		"note": null,
		"tags": ["fast"]
	}`))
	if err != nil {
		t.Fatalf("InferJSON s1: %v", err)
	}
	s2, err := InferJSON([]byte(`{
		"id": "660e8400-e29b-41d4-a716-446655440001",
		"amount": 100.5,
		"email": "not-an-email",
		"note": "vip",
		"tags": ["reliable"],
		"tier": "pro"
	}`))
	if err != nil {
		t.Fatalf("InferJSON s2: %v", err)
	}

	merged := Merge(s1, s2)
	js := ToJSONSchema(merged)

	wantReq := []string{"amount", "email", "id", "note", "tags"}
	if !reflect.DeepEqual(merged.Required, wantReq) {
		t.Fatalf("Required mismatch: got %v; want %v", merged.Required, wantReq)
	}

	props := js["properties"].(map[string]any)
	amount := props["amount"].(map[string]any)
	if amount["type"] != "number" {
		t.Errorf("expected integer ⊔ number = number, got %v", amount["type"])
	}
	if amount["minimum"].(float64) != 100 || amount["maximum"].(float64) != 100.5 {
		t.Errorf("unexpected bounds: %v", amount)
	}

	idProp := props["id"].(map[string]any)
	if idProp["format"] != "uuid" {
		t.Errorf("expected uuid format preserved, got %v", idProp["format"])
	}

	emailProp := props["email"].(map[string]any)
	if _, hasFormat := emailProp["format"]; hasFormat {
		t.Errorf("expected email format generalized away when mismatched, got %v", emailProp["format"])
	}

	noteProp := props["note"].(map[string]any)
	if !reflect.DeepEqual(noteProp["type"], []string{"null", "string"}) {
		t.Errorf("expected nullable string, got %v", noteProp["type"])
	}

	// Heterogeneous union -> oneOf.
	strNode := InferValue("ok")
	boolNode := InferValue(true)
	union := Merge(strNode, boolNode)
	unionSchema := ToJSONSchema(union)
	if _, ok := unionSchema["oneOf"]; !ok {
		t.Fatalf("expected oneOf for string ⊔ boolean, got %v", unionSchema)
	}
}
