package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultLoadAndValidation(t *testing.T) {
	def := Default()
	if err := Validate(def); err != nil {
		t.Fatalf("Default() failed validation: %v", err)
	}

	validPath := filepath.Join(t.TempDir(), "refract.json")
	if err := os.WriteFile(validPath, []byte(`{
		"redaction": {"mode": "mask", "redact_pii": true, "entropy_threshold": 4.5},
		"diff": {"ignore_paths": ["$..timestamp"], "latency_ratio_threshold": 2.0, "latency_min_delta_ms": 20},
		"chaos": {"profile": "flaky-edge", "seed": 42}
	}`), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	loaded, err := Load(validPath)
	if err != nil {
		t.Fatalf("Load valid config: %v", err)
	}
	if loaded.Redaction.Mode != "mask" || !loaded.Redaction.RedactPII || loaded.Chaos.Seed != 42 {
		t.Fatalf("unexpected loaded config: %+v", loaded)
	}

	unknownFieldPath := filepath.Join(t.TempDir(), "bad_unknown.json")
	_ = os.WriteFile(unknownFieldPath, []byte(`{"bogus_field": 123}`), 0o644)
	if _, err := Load(unknownFieldPath); err == nil {
		t.Error("expected error for unknown JSON field")
	}

	badMode := Default()
	badMode.Redaction.Mode = "invalid"
	if err := Validate(badMode); err == nil {
		t.Error("expected validation error for bad redaction mode")
	}

	badChaos := Default()
	badChaos.Chaos.Profile = "nonexistent"
	if err := Validate(badChaos); err == nil {
		t.Error("expected validation error for bad chaos profile")
	}

	badBytes := Default()
	badBytes.Proxy.MaxBodyBytes = 0
	if err := Validate(badBytes); err == nil {
		t.Error("expected validation error for zero max_body_bytes")
	}
}
