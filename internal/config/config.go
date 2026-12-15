// Package config loads and validates declarative refract.json project
// configuration files.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/nosleepman1/refract/internal/chaos"
	"github.com/nosleepman1/refract/internal/redact"
)

// Config represents the declarative refract.json configuration schema.
type Config struct {
	Redaction RedactionConfig `json:"redaction"`
	Diff      DiffConfig      `json:"diff"`
	Chaos     ChaosConfig     `json:"chaos"`
	Proxy     ProxyConfig     `json:"proxy"`
	Verify    VerifyConfig    `json:"verify"`
}

// RedactionConfig configures DLP redaction defaults.
type RedactionConfig struct {
	Mode             string   `json:"mode"`
	RedactPII        bool     `json:"redact_pii"`
	ExtraHeaders     []string `json:"extra_headers,omitempty"`
	ExtraKeys        []string `json:"extra_keys,omitempty"`
	EntropyThreshold float64  `json:"entropy_threshold"`
}

// DiffConfig configures semantic comparison and latency regression thresholds.
type DiffConfig struct {
	IgnorePaths           []string `json:"ignore_paths,omitempty"`
	IgnoreQuery           []string `json:"ignore_query,omitempty"`
	StrictValues          bool     `json:"strict_values"`
	LatencyRatioThreshold float64  `json:"latency_ratio_threshold"`
	LatencyMinDeltaMs     float64  `json:"latency_min_delta_ms"`
	StrictLatency         bool     `json:"strict_latency"`
	CompareHeaders        []string `json:"compare_headers,omitempty"`
}

// ChaosConfig configures default chaos profile and seed.
type ChaosConfig struct {
	Profile string   `json:"profile"`
	Seed    uint64   `json:"seed"`
	Routes  []string `json:"routes,omitempty"`
}

// ProxyConfig configures recording and shadow proxy limits.
type ProxyConfig struct {
	MaxBodyBytes  int64 `json:"max_body_bytes"`
	ShadowWorkers int   `json:"shadow_workers"`
	QueueSize     int   `json:"queue_size"`
}

// VerifyConfig configures live target verification concurrency and timeouts.
type VerifyConfig struct {
	Concurrency int `json:"concurrency"`
	TimeoutMs   int `json:"timeout_ms"`
}

// Default returns production-safe baseline configuration values.
func Default() Config {
	return Config{
		Redaction: RedactionConfig{
			Mode:             redact.ModeTokenize,
			RedactPII:        false,
			EntropyThreshold: 4.2,
		},
		Diff: DiffConfig{
			LatencyRatioThreshold: 1.5,
			LatencyMinDeltaMs:     15.0,
		},
		Chaos: ChaosConfig{
			Profile: "none",
			Seed:    1,
		},
		Proxy: ProxyConfig{
			MaxBodyBytes:  4 * 1024 * 1024,
			ShadowWorkers: 8,
			QueueSize:     256,
		},
		Verify: VerifyConfig{
			Concurrency: 4,
			TimeoutMs:   10000,
		},
	}
}

// Load reads, strictly decodes, and validates a refract JSON configuration file.
func Load(path string) (Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg := Default()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := Validate(cfg); err != nil {
		return Config{}, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return cfg, nil
}

// Validate enforces structural and domain bounds on c.
func Validate(c Config) error {
	switch c.Redaction.Mode {
	case redact.ModeTokenize, redact.ModeMask, redact.ModeOff:
	default:
		return fmt.Errorf("invalid redaction.mode %q", c.Redaction.Mode)
	}
	if c.Redaction.EntropyThreshold < 1.0 || c.Redaction.EntropyThreshold > 8.0 {
		return fmt.Errorf("redaction.entropy_threshold must be in [1.0, 8.0], got %v", c.Redaction.EntropyThreshold)
	}
	if c.Diff.LatencyRatioThreshold < 1.0 {
		return fmt.Errorf("diff.latency_ratio_threshold must be >= 1.0, got %v", c.Diff.LatencyRatioThreshold)
	}
	if c.Diff.LatencyMinDeltaMs < 0 {
		return errors.New("diff.latency_min_delta_ms must be >= 0")
	}
	if c.Chaos.Profile != "" && !slices.Contains(chaos.ListProfiles(), c.Chaos.Profile) {
		return fmt.Errorf("unknown chaos.profile %q", c.Chaos.Profile)
	}
	if c.Proxy.MaxBodyBytes <= 0 {
		return errors.New("proxy.max_body_bytes must be > 0")
	}
	if c.Proxy.ShadowWorkers <= 0 || c.Proxy.QueueSize <= 0 {
		return errors.New("proxy.shadow_workers and proxy.queue_size must be > 0")
	}
	if c.Verify.Concurrency <= 0 || c.Verify.TimeoutMs <= 0 {
		return errors.New("verify.concurrency and verify.timeout_ms must be > 0")
	}
	return nil
}
