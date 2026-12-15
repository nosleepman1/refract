package canonical

import (
	"testing"
)

func TestMarshalDeterminism(t *testing.T) {
	type nested struct {
		Z string `json:"z"`
		A int    `json:"a"`
	}
	input := map[string]any{
		"beta":  []any{map[string]any{"d": 4, "c": 3}, true, nil, "hello & <world>"},
		"alpha": nested{Z: "last", A: 1},
	}

	got, err := Marshal(input)
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}
	want := `{"alpha":{"a":1,"z":"last"},"beta":[{"c":3,"d":4},true,null,"hello & <world>"]}`
	if string(got) != want {
		t.Fatalf("Marshal mismatch:\n got: %s\nwant: %s", got, want)
	}

	// Verify repeated marshaling yields identical output and hash.
	for i := 0; i < 10; i++ {
		again, err := Marshal(input)
		if err != nil {
			t.Fatalf("Marshal iteration %d failed: %v", i, err)
		}
		if string(again) != want {
			t.Fatalf("non-deterministic Marshal on iteration %d: %s", i, again)
		}
	}
}

func TestNormalizeJSONAndPruning(t *testing.T) {
	tests := []struct {
		name        string
		raw         string
		ignorePaths []string
		want        string
		wantErr     bool
	}{
		{
			name:        "sorts nested keys and preserves numeric precision",
			raw:         `{ "b": 1.50, "a": { "y": 2, "x": 1 } }`,
			ignorePaths: nil,
			want:        `{"a":{"x":1,"y":2},"b":1.50}`,
		},
		{
			name:        "prunes top-level and wildcard array fields",
			raw:         `{"timestamp":"2026-01-01","items":[{"id":"1","name":"a"},{"id":"2","name":"b"}]}`,
			ignorePaths: []string{"$.timestamp", "$.items[*].id"},
			want:        `{"items":[{"name":"a"},{"name":"b"}]}`,
		},
		{
			name:        "prunes recursive descent fields",
			raw:         `{"request_id":"r1","nested":{"request_id":"r2","ok":true}}`,
			ignorePaths: []string{"$..request_id"},
			want:        `{"nested":{"ok":true}}`,
		},
		{
			name:        "handles unicode strings",
			raw:         `{"greeting":"héllo 世界"}`,
			ignorePaths: nil,
			want:        `{"greeting":"héllo 世界"}`,
		},
		{
			name:    "rejects empty input",
			raw:     "   ",
			wantErr: true,
		},
		{
			name:    "rejects invalid json",
			raw:     `{"a":`,
			wantErr: true,
		},
		{
			name:    "rejects trailing json tokens",
			raw:     `{"a":1}{"b":2}`,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NormalizeJSON([]byte(tt.raw), tt.ignorePaths)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %s", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if string(got) != tt.want {
				t.Errorf("got %s; want %s", got, tt.want)
			}
		})
	}
}

func TestHashJSONEquivalence(t *testing.T) {
	a := `{"b": 2, "a": 1, "ts": "t1"}`
	b := `{"a": 1, "ts": "t2", "b": 2}`

	ha, err := HashJSON([]byte(a), []string{"$.ts"})
	if err != nil {
		t.Fatalf("HashJSON(a) error: %v", err)
	}
	hb, err := HashJSON([]byte(b), []string{"$.ts"})
	if err != nil {
		t.Fatalf("HashJSON(b) error: %v", err)
	}
	if ha != hb {
		t.Fatalf("expected identical hashes after ignoring $.ts: %s != %s", ha, hb)
	}
	if len(ha) != 64 {
		t.Fatalf("expected 64-char sha256 hex, got %d", len(ha))
	}
}

func TestNormalizeQuery(t *testing.T) {
	tests := []struct {
		name   string
		raw    string
		ignore []string
		want   string
	}{
		{
			name:   "empty query",
			raw:    "",
			ignore: nil,
			want:   "",
		},
		{
			name:   "sorts keys and repeated values while dropping ignored",
			raw:    "z=2&a=9&a=1&nonce=xyz",
			ignore: []string{"nonce"},
			want:   "a=1&a=9&z=2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NormalizeQuery(tt.raw, tt.ignore)
			if got != tt.want {
				t.Errorf("got %q; want %q", got, tt.want)
			}
		})
	}
}
