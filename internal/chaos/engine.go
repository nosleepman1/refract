package chaos

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"time"
)

const seedMix uint64 = 0x9e3779b97f4a7c15

// Engine produces deterministic, reproducible fault and latency decisions
// driven by a seeded 64-bit PCG generator.
type Engine struct {
	mu     sync.Mutex
	policy Policy
	rng    *rand.Rand
	step   uint64
}

// NewEngine initializes a chaos Engine from policy.
func NewEngine(policy Policy) *Engine {
	seed := policy.Seed
	if seed == 0 {
		seed = 1
	}
	policy.Seed = seed
	return &Engine{
		policy: policy,
		rng:    rand.New(rand.NewPCG(seed, seed^seedMix)),
	}
}

// Enabled reports whether chaos injection is active.
func (e *Engine) Enabled() bool {
	return e != nil && e.policy.Enabled
}

// Evaluate computes the next deterministic chaos Decision for a request.
func (e *Engine) Evaluate(method, path string) Decision {
	if e == nil || !e.policy.Enabled {
		return Decision{}
	}
	if !matchesAnyRoute(method, path, e.policy.Routes) {
		return Decision{}
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	e.step++
	step := e.step

	var reasons []string
	delayMs := float64(max(0, e.policy.BaseLatencyMs))
	if e.policy.JitterMs > 0 {
		// Triangular-like sample from averaging two uniforms for realistic jitter.
		u := (e.rng.Float64() + e.rng.Float64()) / 2.0
		delayMs += u * float64(e.policy.JitterMs)
	}
	if e.policy.SpikeProbability > 0 && e.rng.Float64() < e.policy.SpikeProbability {
		mult := e.policy.SpikeMultiplier
		if mult < 1 {
			mult = 2.0
		}
		if delayMs < 10 {
			delayMs = 25
		}
		delayMs *= mult
		reasons = append(reasons, fmt.Sprintf("spike(x%.1f)", mult))
	}

	var injectStatus int
	var injectBody []byte
	if e.policy.ErrorRate > 0 && e.rng.Float64() < e.policy.ErrorRate {
		statuses := e.policy.ErrorStatuses
		if len(statuses) == 0 {
			statuses = []int{http.StatusServiceUnavailable}
		}
		injectStatus = statuses[e.rng.IntN(len(statuses))]
		injectBody, _ = json.Marshal(map[string]any{
			"error":  "refract_chaos_fault",
			"status": injectStatus,
			"seed":   e.policy.Seed,
			"step":   step,
			"method": method,
			"path":   path,
		})
		reasons = append(reasons, fmt.Sprintf("fault(%d)", injectStatus))
	}

	var truncRatio float64
	if injectStatus == 0 && e.policy.TruncateRate > 0 && e.rng.Float64() < e.policy.TruncateRate {
		ratio := e.policy.TruncateRatio
		if ratio <= 0 || ratio >= 1 {
			ratio = 0.5
		}
		truncRatio = ratio
		reasons = append(reasons, fmt.Sprintf("truncate(%.2f)", ratio))
	}

	if delayMs > 0 && len(reasons) == 0 {
		reasons = append(reasons, fmt.Sprintf("latency(%.0fms)", delayMs))
	}

	applied := delayMs > 0 || injectStatus > 0 || truncRatio > 0
	return Decision{
		Applied:       applied,
		Seed:          e.policy.Seed,
		Step:          step,
		Delay:         time.Duration(delayMs * float64(time.Millisecond)),
		InjectStatus:  injectStatus,
		InjectBody:    injectBody,
		TruncateRatio: truncRatio,
		Reason:        strings.Join(reasons, "+"),
	}
}

// ApplyTruncation returns a truncated prefix of body according to ratio in (0, 1).
func ApplyTruncation(body []byte, ratio float64) []byte {
	if len(body) == 0 || ratio <= 0 || ratio >= 1 {
		return body
	}
	cut := int(float64(len(body)) * ratio)
	if cut < 1 {
		cut = 1
	}
	if cut >= len(body) {
		return body
	}
	out := make([]byte, cut)
	copy(out, body[:cut])
	return out
}

func matchesAnyRoute(method, path string, routes []string) bool {
	if len(routes) == 0 {
		return true
	}
	upperMethod := strings.ToUpper(method)
	for _, r := range routes {
		pattern := strings.TrimSpace(r)
		if pattern == "" || pattern == "*" {
			return true
		}
		if parts := strings.SplitN(pattern, " ", 2); len(parts) == 2 {
			patMethod := strings.ToUpper(strings.TrimSpace(parts[0]))
			patPath := strings.TrimSpace(parts[1])
			if (patMethod == "*" || patMethod == upperMethod) && globMatch(patPath, path) {
				return true
			}
			continue
		}
		if globMatch(pattern, path) {
			return true
		}
	}
	return false
}

func globMatch(pattern, text string) bool {
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(text, strings.TrimSuffix(pattern, "*"))
	}
	return pattern == text
}
