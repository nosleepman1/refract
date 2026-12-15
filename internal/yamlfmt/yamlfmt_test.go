package yamlfmt

import (
	"strings"
	"testing"
)

func TestMarshalDeterministicAndQuoted(t *testing.T) {
	doc := map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":   "Payments: Core API",
			"version": "200",
			"enabled": "true",
			"empty":   "",
		},
		"paths": map[string]any{
			"/users/{user_id}": map[string]any{
				"get": map[string]any{
					"responses": map[string]any{
						"200": map[string]any{
							"description": "OK",
						},
					},
				},
			},
		},
		"tags":  []any{"alpha", "beta"},
		"items": []any{map[string]any{"b": 2, "a": 1}, map[string]any{}},
		"empty": map[string]any{},
		"list":  []any{},
		"notes": "line1\nline2",
	}

	gotBytes, err := Marshal(doc)
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}
	got := string(gotBytes)

	for _, wantSub := range []string{
		`openapi: 3.1.0`,
		`version: "200"`,
		`enabled: "true"`,
		`empty: ""`,
		`title: "Payments: Core API"`,
		`"/users/{user_id}":`,
		`"200":`,
		`- alpha`,
		`- a: 1`,
		`list: []`,
		`empty: {}`,
		"notes: |",
	} {
		if !strings.Contains(got, wantSub) {
			t.Errorf("YAML output missing %q:\n%s", wantSub, got)
		}
	}

	again, err := Marshal(doc)
	if err != nil || string(again) != got {
		t.Fatalf("non-deterministic YAML output")
	}
}
